import os
import hmac
import hashlib
import httpx
from fastapi import APIRouter, Request, HTTPException, Depends
from pydantic import BaseModel, Field, ValidationError
from typing import Literal
from utils.logger import get_logger
from utils.supabase_client import get_supabase
from api.auth import require_user

logger = get_logger(__name__)

router = APIRouter(prefix="/payments", tags=["payments"])

LEMON_SQUEEZY_API_KEY = os.getenv("LEMON_SQUEEZY_API_KEY")
LEMON_SQUEEZY_STORE_ID = os.getenv("LEMON_SQUEEZY_STORE_ID")
LEMON_SQUEEZY_WEBHOOK_SECRET = os.getenv("LEMON_SQUEEZY_WEBHOOK_SECRET")

# Only explicitly configured provider variants may grant a paid plan.
PLAN_VARIANTS = {
    "pro_monthly": os.getenv("LS_VARIANT_PRO_MONTHLY"),
    "pro_1week": os.getenv("LS_VARIANT_PRO_1WEEK"),
    "enterprise_monthly": os.getenv("LS_VARIANT_ENT_MONTHLY"),
}

class CheckoutRequest(BaseModel):
    plan: Literal["pro", "enterprise"]
    period: Literal["monthly", "1week"]


class CheckoutMetadata(BaseModel):
    user_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")
    plan: str | None = None
    period: str | None = None


class WebhookMeta(BaseModel):
    event_name: str
    custom_data: CheckoutMetadata | None = None


class SubscriptionAttributes(BaseModel):
    status: str
    user_email: str = Field(min_length=1, max_length=320)
    customer_id: int | str
    variant_id: int | str


class Subscription(BaseModel):
    id: str | int
    attributes: SubscriptionAttributes


class WebhookEvent(BaseModel):
    meta: WebhookMeta
    data: dict | None = None


@router.post("/checkout")
async def create_checkout(req: CheckoutRequest, user: dict = Depends(require_user)):
    # The buyer is always the signed-in user, never a client-supplied id
    selection = f"{req.plan}_{req.period}"
    if selection not in PLAN_VARIANTS:
        raise HTTPException(status_code=400, detail="Invalid plan or period")

    variant_id = PLAN_VARIANTS[selection]
    if not (LEMON_SQUEEZY_API_KEY and variant_id and variant_id.isdigit()
            and LEMON_SQUEEZY_STORE_ID and LEMON_SQUEEZY_STORE_ID.isdigit()):
        raise HTTPException(status_code=503, detail="Checkout is not configured")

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
                logger.error("Checkout returned HTTP %s", response.status_code)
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

    try:
        event = WebhookEvent.model_validate_json(body)
    except ValidationError:
        raise HTTPException(status_code=400, detail="Invalid webhook payload")
    event_name = event.meta.event_name
    if event_name not in ("subscription_created", "subscription_updated", "subscription_expired"):
        return {"status": "ignored"}
    custom_data = event.meta.custom_data
    if not custom_data:
        raise HTTPException(status_code=400, detail="Missing user_id")
    user_id = custom_data.user_id
    if event_name != "subscription_expired":
        try:
            subscription = Subscription.model_validate(event.data)
        except ValidationError:
            raise HTTPException(status_code=400, detail="Invalid subscription")
        attributes = subscription.attributes
        if attributes.status not in {"active", "on_trial", "past_due"}:
            return {"status": "ignored"}
        variant = PLAN_VARIANTS.get(f"{custom_data.plan}_{custom_data.period}")
        if not variant or not variant.isdigit() or str(attributes.variant_id) != variant:
            raise HTTPException(status_code=400, detail="Subscription variant mismatch")

    supabase = get_supabase()
    try:
        if event_name == "subscription_expired":
            # Downgrade, never delete: deleting a profile cascades to scan history.
            # "cancelled" is not handled: access lasts until the subscription expires.
            supabase.table("profiles").update({"plan": "free"}).eq("id", user_id).execute()
            logger.info(f"Downgraded user {user_id} to free")
        else:
            supabase.table("profiles").upsert({
                "id": user_id,
                "email": attributes.user_email,
                "plan": custom_data.plan,
                "plan_period": custom_data.period,
                "stripe_customer_id": str(attributes.customer_id),
                "stripe_subscription_id": str(subscription.id),
            }).execute()
            logger.info("Updated subscription plan")
    except Exception as e:
        logger.error(f"Supabase write error: {e}")
        # A non-2xx answer makes Lemon Squeezy retry the event
        raise HTTPException(status_code=500, detail="Could not update subscription")

    return {"status": "ok"}
