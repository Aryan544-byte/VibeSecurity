import os
import hmac
import hashlib
import json
import httpx
from fastapi import APIRouter, Request, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional, Dict, Any
from utils.logger import get_logger
from utils.supabase_client import get_supabase
from api.auth import require_user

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
    plan: str
    period: str

@router.post("/checkout")
async def create_checkout(req: CheckoutRequest, user: dict = Depends(require_user)):
    # The buyer is always the signed-in user, never a client-supplied id
    variant_id = PLAN_VARIANTS.get(f"{req.plan}_{req.period}")
    if not variant_id:
        raise HTTPException(status_code=400, detail="Invalid plan or period")

    if not LEMON_SQUEEZY_API_KEY:
        # Mock URL for development if no keys are provided
        return {"url": "https://example.com/mock-checkout-lemon-squeezy"}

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
                                    "user_id": user["id"],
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
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Checkout error: {e}")
        raise HTTPException(status_code=500, detail="Checkout error")

@router.post("/portal")
async def get_portal(req: Request):
    return {"url": "https://app.lemonsqueezy.com/my-orders/"}

@router.post("/webhook")
async def webhook(req: Request):
    # Fail closed: without a secret nobody can be verified
    if not LEMON_SQUEEZY_WEBHOOK_SECRET:
        raise HTTPException(status_code=503, detail="Webhook is not configured")

    signature = req.headers.get("x-signature")
    if not signature:
        raise HTTPException(status_code=400, detail="Missing signature")

    body = await req.body()
    expected = hmac.new(LEMON_SQUEEZY_WEBHOOK_SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.encode(), signature.encode()):
        raise HTTPException(status_code=400, detail="Invalid signature")

    data = json.loads(body)
    meta = data.get("meta", {})
    event_name = meta.get("event_name")
    custom_data = meta.get("custom_data", {})
    user_id = custom_data.get("user_id")

    if event_name not in ("subscription_created", "subscription_updated", "subscription_expired"):
        return {"status": "ignored"}
    if not user_id:
        raise HTTPException(status_code=400, detail="Missing user_id")

    supabase = get_supabase()
    try:
        if event_name == "subscription_expired":
            # Downgrade, never delete: deleting a profile cascades to scan history.
            # "cancelled" is not handled: access lasts until the subscription expires.
            supabase.table("profiles").update({"plan": "free"}).eq("id", user_id).execute()
            logger.info(f"Downgraded user {user_id} to free")
        else:
            attributes = data["data"]["attributes"]
            if attributes.get("status") in ["active", "on_trial", "past_due"]:
                supabase.table("profiles").upsert({
                    "id": user_id,
                    "email": attributes.get("user_email", "unknown@example.com"),
                    "plan": custom_data.get("plan"),
                    "plan_period": custom_data.get("period"),
                    "stripe_customer_id": str(attributes.get("customer_id")),  # Reusing columns
                    "stripe_subscription_id": str(data["data"]["id"]),
                }).execute()
                logger.info(f"Updated user {user_id} to plan {custom_data.get('plan')}")
    except Exception as e:
        logger.error(f"Supabase write error: {e}")
        # A non-2xx answer makes Lemon Squeezy retry the event
        raise HTTPException(status_code=500, detail="Could not update subscription")

    return {"status": "ok"}
