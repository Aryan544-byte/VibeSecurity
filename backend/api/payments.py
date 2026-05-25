import os
import hmac
import hashlib
import json
import httpx
from fastapi import APIRouter, Request, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional, Dict, Any
from utils.logger import get_logger
from supabase import Client
from utils.supabase_client import get_supabase

logger = get_logger(__name__)

router = APIRouter(prefix="/payments", tags=["payments"])

LEMON_SQUEEZY_API_KEY = os.getenv("LEMON_SQUEEZY_API_KEY")
LEMON_SQUEEZY_STORE_ID = os.getenv("LEMON_SQUEEZY_STORE_ID")
LEMON_SQUEEZY_WEBHOOK_SECRET = os.getenv("LEMON_SQUEEZY_WEBHOOK_SECRET")

# Mock Variant IDs for plans
PLAN_VARIANTS = {
    "pro_monthly": os.getenv("LS_VARIANT_PRO_MONTHLY", "mock_pro_monthly"),
    "pro_1week": os.getenv("LS_VARIANT_PRO_1WEEK", "mock_pro_1week"),
    "enterprise_monthly": os.getenv("LS_VARIANT_ENT_MONTHLY", "mock_ent_monthly"),
}

class CheckoutRequest(BaseModel):
    user_id: str
    plan: str
    period: str

@router.post("/checkout")
async def create_checkout(req: CheckoutRequest):
    if not LEMON_SQUEEZY_API_KEY:
        # Mock URL for development if no keys are provided
        return {"url": "https://example.com/mock-checkout-lemon-squeezy"}

    variant_key = f"{req.plan}_{req.period}"
    variant_id = PLAN_VARIANTS.get(variant_key)

    if not variant_id:
        raise HTTPException(status_code=400, detail="Invalid plan or period")

    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                "https://api.lemonsqueezy.com/v1/checkouts",
                headers={
                    "Authorization": f"Bearer {LEMON_SQUEEZY_API_KEY}",
                    "Accept": "application/vnd.api+json",
                    "Content-Type": "application/vnd.api+json"
                },
                json={
                    "data": {
                        "type": "checkouts",
                        "attributes": {
                            "checkout_data": {
                                "custom": {
                                    "user_id": req.user_id,
                                    "plan": req.plan,
                                    "period": req.period
                                }
                            }
                        },
                        "relationships": {
                            "store": {
                                "data": {
                                    "type": "stores",
                                    "id": str(LEMON_SQUEEZY_STORE_ID)
                                }
                            },
                            "variant": {
                                "data": {
                                    "type": "variants",
                                    "id": str(variant_id)
                                }
                            }
                        }
                    }
                }
            )
            if response.status_code != 201:
                logger.error(f"Lemon Squeezy error: {response.text}")
                raise HTTPException(status_code=500, detail="Failed to create checkout")
            
            data = response.json()
            checkout_url = data["data"]["attributes"]["url"]
            return {"url": checkout_url}
    except Exception as e:
        logger.error(f"Checkout error: {e}")
        raise HTTPException(status_code=500, detail="Checkout error")

@router.post("/portal")
async def get_portal(req: Request):
    return {"url": "https://app.lemonsqueezy.com/my-orders/"}

@router.post("/webhook")
async def webhook(req: Request, supabase: Client = Depends(get_supabase)):
    signature = req.headers.get("x-signature")
    if not signature:
        raise HTTPException(status_code=400, detail="Missing signature")
    
    body = await req.body()
    
    if LEMON_SQUEEZY_WEBHOOK_SECRET:
        secret = LEMON_SQUEEZY_WEBHOOK_SECRET.encode("utf-8")
        h = hmac.new(secret, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(h, signature):
            raise HTTPException(status_code=400, detail="Invalid signature")
    
    data = json.loads(body)
    event_name = data.get("meta", {}).get("event_name")
    
    if event_name in ["subscription_created", "subscription_updated"]:
        custom_data = data["meta"].get("custom_data", {})
        user_id = custom_data.get("user_id")
        plan = custom_data.get("plan")
        period = custom_data.get("period")
        
        attributes = data["data"]["attributes"]
        status = attributes.get("status")
        subscription_id = str(data["data"]["id"])
        customer_id = str(attributes.get("customer_id"))
        
        if status in ["active", "on_trial", "past_due"]:
            try:
                # Update user profile
                supabase.table("profiles").upsert({
                    "id": user_id,
                    "email": attributes.get("user_email", "unknown@example.com"),
                    "plan": plan,
                    "plan_period": period,
                    "stripe_customer_id": customer_id, # Reusing columns for simplicity
                    "stripe_subscription_id": subscription_id
                }).execute()
                logger.info(f"Updated user {user_id} to plan {plan}")
            except Exception as e:
                logger.error(f"Supabase update error: {e}")
            
    elif event_name in ["subscription_cancelled", "subscription_expired"]:
        custom_data = data["meta"].get("custom_data", {})
        user_id = custom_data.get("user_id")
        
        try:
            supabase.table("profiles").delete().eq("id", user_id).execute()
            logger.info(f"Downgraded user {user_id} to free")
        except Exception as e:
            logger.error(f"Supabase delete error: {e}")

    return {"status": "ok"}
