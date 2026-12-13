"""OpenRide A2A v1.0 Interoperability Proof — Python Client (a2a-sdk) <-> TypeScript Servers (@a2a-js/sdk).

Demonstrates wire-level interoperability across independent languages/SDKs:
1. Discovers TypeScript DriverAgent AgentCard via /.well-known/agent-card.json
2. Sends an OpenRide quote_request to busy Driver Alfa (triggering federated JWT handoff to Beta)
3. Receives RideQuoteOffer with handoffChain ["driver-alfa", "driver-beta"] and 0 LLM tokens
4. Confirms booking directly against Beta's TypeScript A2A endpoint and validates the receipt
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import uuid
from typing import Any

import httpx
from google.protobuf import json_format, struct_pb2
from a2a.client import A2ACardResolver, ClientConfig, create_client
from a2a.types import (
    Message,
    Part,
    Role,
    SendMessageConfiguration,
    SendMessageRequest,
    StreamResponse,
)

OPENRIDE_EXTENSION_URI = "https://openride.dev/ext/mobility/v1"


def dict_to_proto_value(data: dict[str, Any]) -> struct_pb2.Value:
    val = struct_pb2.Value()
    json_format.ParseDict(data, val)
    return val


def extract_openride_payload(events: list[StreamResponse]) -> dict[str, Any]:
    """Extracts the latest OpenRide JSON data part from A2A v1.0 StreamResponse events."""
    found: dict[str, Any] | None = None

    def scan_parts(parts: Any) -> None:
        nonlocal found
        for part in parts:
            if part.WhichOneof("content") == "data":
                as_dict = json_format.MessageToDict(part.data)
                if isinstance(as_dict, dict) and "kind" in as_dict:
                    found = as_dict

    for ev in events:
        which = ev.WhichOneof("payload")
        if which == "artifact_update" and ev.artifact_update.HasField("artifact"):
            scan_parts(ev.artifact_update.artifact.parts)
        elif which == "status_update" and ev.status_update.status.HasField("message"):
            scan_parts(ev.status_update.status.message.parts)
        elif which == "task":
            for art in ev.task.artifacts:
                scan_parts(art.parts)
            if ev.task.status.HasField("message"):
                scan_parts(ev.task.status.message.parts)
        elif which == "message":
            scan_parts(ev.message.parts)

    if found is None:
        raise RuntimeError(f"No OpenRide JSON data part found in {len(events)} A2A response event(s)")
    return found


async def send_openride_action(
    http_client: httpx.AsyncClient,
    base_url: str,
    payload: dict[str, Any],
    summary: str,
) -> dict[str, Any]:
    client = await create_client(
        base_url,
        client_config=ClientConfig(
            streaming=False,
            httpx_client=http_client,
            accepted_output_modes=["application/json", "text/plain"],
        ),
    )

    msg = Message(
        message_id=f"py_msg_{uuid.uuid4().hex[:12]}",
        role=Role.ROLE_USER,
        extensions=[OPENRIDE_EXTENSION_URI],
        parts=[
            Part(text=summary, media_type="text/plain"),
            Part(data=dict_to_proto_value(payload), media_type="application/json"),
        ],
    )

    req = SendMessageRequest(
        message=msg,
        configuration=SendMessageConfiguration(
            accepted_output_modes=["application/json", "text/plain"],
            return_immediately=False,
        ),
    )

    events: list[StreamResponse] = []
    async for ev in client.send_message(req):
        events.append(ev)

    return extract_openride_payload(events)


async def run_interop(alfa_url: str, beta_url: str) -> None:
    # trust_env=False avoids Windows corporate/system proxy hijacking 127.0.0.1 loopback requests
    async with httpx.AsyncClient(timeout=15.0, trust_env=False) as http_client:
        # 1. Discover Alfa's AgentCard using official Python A2ACardResolver
        resolver = A2ACardResolver(httpx_client=http_client, base_url=alfa_url)
        card = await resolver.get_agent_card()
        ext_uris = [ext.uri for ext in card.capabilities.extensions]
        assert OPENRIDE_EXTENSION_URI in ext_uris, f"Missing OpenRide extension in {ext_uris}"
        print(f"[Python a2a-sdk] ✓ Discovered TS AgentCard: '{card.name}' (ext={OPENRIDE_EXTENSION_URI})")

        # 2. Request quote on Alfa's BUSY slot (11:15 UTC) -> triggers federated handoff to Beta
        quote_req = {
            "kind": "openride.quote_request",
            "requestId": f"py-req-{uuid.uuid4().hex[:8]}",
            "passengerId": "pax-python-sdk",
            "pickup": {"lat": -25.432, "lng": -49.271, "zoneLabel": "Centro"},
            "dropoff": {"lat": -25.5317, "lng": -49.1758, "zoneLabel": "Aeroporto Afonso Pena"},
            "scheduledAtIso": "2026-12-14T11:15:00Z",
            "passengersCount": 1,
            "allowHandoff": True,
        }

        offer = await send_openride_action(
            http_client,
            alfa_url,
            quote_req,
            "Python Passenger requesting quote on Alfa's busy window",
        )

        assert offer.get("kind") == "openride.quote_offer", f"Unexpected quote response: {offer}"
        assert offer.get("providerDriverId") == "driver-beta", f"Expected driver-beta, got {offer}"
        assert offer.get("viaHandoffFromDriverId") == "driver-alfa", f"Missing handoff origin: {offer}"
        assert offer.get("handoffChain") == ["driver-alfa", "driver-beta"], f"Bad chain: {offer}"
        assert offer["policyAudit"]["llmTokensUsed"] == 0, "Expected 0 LLM tokens!"

        print(
            f"[Python a2a-sdk] ✓ Received federated handoff quote {offer['quoteId']}: "
            f"chain={offer['handoffChain']}, fare=R$ {offer['fareBrl']:.2f}, llmTokens=0"
        )

        # 3. Confirm directly against fulfilling colleague's URL (Beta TypeScript A2A Server)
        provider_url = offer["providerUrl"]
        assert provider_url.rstrip("/") == beta_url.rstrip("/"), (
            f"Expected providerUrl {beta_url}, got {provider_url}"
        )

        confirm_cmd = {
            "kind": "openride.confirm_booking",
            "idempotencyKey": f"py-idem-{uuid.uuid4().hex[:10]}",
            "quoteId": offer["quoteId"],
            "passengerId": "pax-python-sdk",
            "acceptedFareCents": int(offer["fareCents"]),
            "paymentMethod": "pix_direct",
        }

        receipt = await send_openride_action(
            http_client,
            provider_url,
            confirm_cmd,
            f"Python Passenger confirming quote {offer['quoteId']} directly with Beta",
        )

        assert receipt.get("kind") == "openride.booking_receipt", f"Unexpected receipt: {receipt}"
        assert receipt.get("providerDriverId") == "driver-beta"
        assert receipt.get("viaHandoffFromDriverId") == "driver-alfa"
        assert receipt.get("handoffChain") == ["driver-alfa", "driver-beta"]
        assert receipt["paymentSettlement"]["platformFeeCents"] == 0

        print(
            f"[Python a2a-sdk] ✓ Confirmed booking {receipt['bookingId']} directly with TS Beta! "
            f"Fare=R$ {receipt['fareBrl']:.2f}, PlatformFee=R$ 0.00, "
            f"HandoffChain={receipt['handoffChain']}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="OpenRide Python A2A v1.0 Interoperability Client")
    parser.add_argument("--alfa-url", required=True, help="Base URL of TS Driver Alfa A2A server")
    parser.add_argument("--beta-url", required=True, help="Base URL of TS Driver Beta A2A server")
    args = parser.parse_args()

    asyncio.run(run_interop(args.alfa_url, args.beta_url))
    return 0


if __name__ == "__main__":
    sys.exit(main())
