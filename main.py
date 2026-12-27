import hashlib
import hmac
import json
import os

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse

app = FastAPI()

VERIFY_TOKEN = "my_store_bot_token_2026"
APP_SECRET = "my_app_secret_2026"


@app.get("/webhook")
async def verify_webhook(
    mode: str = Query(None, alias="hub.mode"),
    token: str = Query(None, alias="hub.verify_token"),
    challenge: str = Query(None, alias="hub.challenge"),
):
  if (
      mode == "subscribe"
      and token
      and challenge
      and hmac.compare_digest(token.encode(), VERIFY_TOKEN.encode())
  ):
    return PlainTextResponse(challenge)
  raise HTTPException(status_code=403, detail="Verification failed")


@app.post("/webhook")
async def receive_message(request: Request):
  body = await request.body()

  signature = request.headers.get("X-Hub-Signature-256", "")
  expected = "sha256=" + hmac.new(
      APP_SECRET.encode(), body, hashlib.sha256
  ).hexdigest()
  if not hmac.compare_digest(signature.encode(), expected.encode()):
    raise HTTPException(status_code=403, detail="Invalid signature")

  try:
    data = json.loads(body)
  except ValueError:
    raise HTTPException(status_code=400, detail="Invalid JSON")

  print(data)

  return PlainTextResponse("EVENT_RECEIVED")