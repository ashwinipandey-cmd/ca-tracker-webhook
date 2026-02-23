"""
CA Final Tracker — Razorpay Webhook Server
Deploy on Railway.app (free). See SETUP_GUIDE.md for full instructions.

ENVIRONMENT VARIABLES (set in Railway dashboard):
  SUPABASE_URL            — your Supabase project URL
  SUPABASE_SERVICE_KEY    — service role key (NOT anon key)
  RAZORPAY_WEBHOOK_SECRET — the secret you set in Razorpay → Settings → Webhooks
"""

import hmac
import hashlib
import json
import os
import logging
from datetime import date, timedelta
from fastapi import FastAPI, Request, Header, HTTPException
from fastapi.responses import JSONResponse
from supabase import create_client, Client

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

app = FastAPI(title="CA Tracker — Razorpay Webhook")

_sb = None

def get_sb():
    global _sb
    if _sb is None:
        _sb = create_client(os.environ["SUPABASE_URL"], os.environ["SUPABASE_SERVICE_KEY"])
    return _sb

PLAN_DAYS = {"3mo": 90, "1yr": 365, "life": None}


def approve_user(email, plan_key, payment_ref=""):
    email    = email.strip().lower()
    plan_key = plan_key.strip().lower()
    if not email or "@" not in email:
        log.warning(f"Skipped — invalid email: {email!r}")
        return
    if plan_key not in PLAN_DAYS:
        log.warning(f"Unknown plan '{plan_key}' — defaulting to 1yr")
        plan_key = "1yr"
    today    = date.today()
    days     = PLAN_DAYS[plan_key]
    plan_end = str(today + timedelta(days=days)) if days else None
    payload  = {
        "email": email, "status": "approved",
        "plan_key": plan_key, "plan_start": str(today),
        "plan_end": plan_end, "approved_at": str(today),
        "note": f"razorpay:{payment_ref}",
    }
    sb = get_sb()
    existing = sb.table("approved_emails").select("id").eq("email", email).execute()
    if existing.data:
        sb.table("approved_emails").update({k: v for k, v in payload.items() if k != "email"}).eq("email", email).execute()
        log.info(f"UPDATED  {email} | plan={plan_key} | expires={plan_end or 'Lifetime'}")
    else:
        sb.table("approved_emails").insert(payload).execute()
        log.info(f"INSERTED {email} | plan={plan_key} | expires={plan_end or 'Lifetime'}")
    try:
        _validate_referral(email, plan_key)
    except Exception as e:
        log.warning(f"Referral check failed: {e}")


def revoke_user(email, reason="halted"):
    email = email.strip().lower()
    if not email:
        return
    get_sb().table("approved_emails").update(
        {"status": "expired", "note": f"revoked:{reason}:{date.today()}"}
    ).eq("email", email).execute()
    log.info(f"REVOKED  {email} | reason={reason}")


def _validate_referral(referred_email, plan_key):
    plan_order = ["3mo", "1yr", "life"]
    try:
        if plan_order.index(plan_key) < plan_order.index("3mo"):
            return
    except ValueError:
        return
    sb  = get_sb()
    row = sb.table("referral_uses").select("*").eq("referred_email", referred_email).eq("validated", False).execute()
    if not row.data:
        return
    rec            = row.data[0]
    referrer_email = rec.get("referrer_email", "")
    if not referrer_email:
        return
    sb.table("referral_uses").update({"validated": True, "plan_used": plan_key, "validated_at": str(date.today())}).eq("id", rec["id"]).execute()
    ae = sb.table("approved_emails").select("note").eq("email", referrer_email).execute()
    old_note = (ae.data[0].get("note") or "") if ae.data else ""
    sb.table("approved_emails").update({"note": old_note + f" | ref_bonus:30d:{date.today()}"}).eq("email", referrer_email).execute()
    log.info(f"Referral bonus applied: {referrer_email} +30 days")


def verify_sig(body, sig):
    secret = os.environ.get("RAZORPAY_WEBHOOK_SECRET", "")
    if not secret:
        log.error("RAZORPAY_WEBHOOK_SECRET not set!")
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig or "")


@app.post("/razorpay-webhook")
async def webhook(request: Request, x_razorpay_signature: str = Header(None, alias="X-Razorpay-Signature")):
    body = await request.body()
    if not verify_sig(body, x_razorpay_signature or ""):
        log.warning("Signature mismatch!")
        raise HTTPException(status_code=400, detail="Invalid signature")
    data  = json.loads(body)
    event = data.get("event", "")
    log.info(f"Event received: {event}")

    if event == "payment.captured":
        entity = data["payload"]["payment"]["entity"]
        email  = entity.get("email", "")
        notes  = entity.get("notes", {})
        approve_user(email, notes.get("plan", "1yr"), payment_ref=entity.get("id", ""))

    elif event in ("subscription.activated", "subscription.charged"):
        entity = data["payload"]["subscription"]["entity"]
        notes  = entity.get("notes", {})
        email  = notes.get("email", "")
        if email:
            approve_user(email, notes.get("plan", "1yr"), payment_ref=entity.get("id", ""))

    elif event in ("subscription.halted", "subscription.cancelled"):
        entity = data["payload"]["subscription"]["entity"]
        email  = entity.get("notes", {}).get("email", "")
        if email:
            revoke_user(email, reason=event.split(".")[1])

    return JSONResponse({"status": "ok", "event": event})


@app.get("/")
def health():
    return {"status": "CA Tracker webhook server running OK"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("webhook_server:app", host="0.0.0.0", port=8000, reload=True)
