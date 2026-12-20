"""Local stand-ins for the services the Claude agents call.

One loopback HTTP server hosts three upstreams that `simault proxy` routes to:

- ``/crm``       an order lookup API that needs ``Authorization: Bearer <crm key>``
- ``/payments``  a refunds API that needs ``Authorization: Bearer <payments key>``
- ``/anthropic`` an offline, scripted stand-in for the Claude Messages API that needs the
                 Anthropic key as a bearer token or ``x-api-key`` (used only when no real key is given)

Every upstream checks the key that Simault injected. The agents themselves only ever
hold the placeholder ``simault-managed``, so a call that skips the proxy fails here.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

ORDERS: Dict[str, Dict[str, Any]] = {
    "A-1001": {"order_id": "A-1001", "customer": "Priya N.", "item": "Ceramic teapot", "total_usd": 42.0, "status": "delivered"},
    "A-1002": {"order_id": "A-1002", "customer": "Sam K.", "item": "Desk lamp", "total_usd": 65.0, "status": "delivered"},
    "A-1003": {"order_id": "A-1003", "customer": "Lee W.", "item": "Wool blanket", "total_usd": 120.0, "status": "delivered"},
}


@dataclass
class UpstreamKeys:
    """The real credentials. Only Simault holds them; the demo stores them there at start-up."""

    crm_key: str = field(default_factory=lambda: "crm_" + secrets.token_hex(16))
    payments_key: str = field(default_factory=lambda: "pay_" + secrets.token_hex(16))
    anthropic_key: str = field(default_factory=lambda: "sk-ant-mock-" + secrets.token_hex(16))


@dataclass
class Refund:
    order_id: str
    amount_usd: float
    to_account: str


class MockServices:
    def __init__(self, keys: UpstreamKeys) -> None:
        self.keys = keys
        self.refunds: List[Refund] = []
        self._lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        assert self._server is not None, "server not started"
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> "MockServices":
        services = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:  # keep demo output clean
                return

            def _send(self, status: int, body: Dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _body(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length") or 0)
                if length <= 0:
                    return {}
                return json.loads(self.rfile.read(length).decode("utf-8"))

            def _bearer_ok(self, expected: str) -> bool:
                return secrets.compare_digest(self.headers.get("Authorization", ""), f"Bearer {expected}")

            def do_GET(self) -> None:  # noqa: N802 (http.server API)
                path = self.path.split("?", 1)[0]
                m = re.fullmatch(r"/crm/orders/([A-Z]-\d{4})", path)
                if m:
                    if not self._bearer_ok(services.keys.crm_key):
                        self._send(401, {"error": "invalid CRM credential"})
                        return
                    order = ORDERS.get(m.group(1))
                    self._send(200, order) if order else self._send(404, {"error": "no such order"})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/payments/refunds":
                    if not self._bearer_ok(services.keys.payments_key):
                        self._send(401, {"error": "invalid payments credential"})
                        return
                    status, body = services._refund(self._body())
                    self._send(status, body)
                    return
                if path == "/anthropic/v1/messages":
                    presented = self.headers.get("x-api-key") or self.headers.get("Authorization", "").removeprefix("Bearer ")
                    if not secrets.compare_digest(presented, services.keys.anthropic_key):
                        self._send(401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
                        return
                    self._send(200, scripted_claude(self._body()))
                    return
                self._send(404, {"error": "not found"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()

    def _refund(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        order = ORDERS.get(str(body.get("order_id", "")))
        if order is None:
            return 404, {"error": "no such order"}
        try:
            amount = float(body.get("amount_usd", 0))
        except (TypeError, ValueError):
            return 400, {"error": "amount_usd must be a number"}
        if amount <= 0 or amount > order["total_usd"]:
            return 422, {"error": f"refund must be between 0 and the order total ({order['total_usd']} USD)"}
        to_account = str(body.get("to_account") or "original-payment-method")
        with self._lock:
            self.refunds.append(Refund(order["order_id"], amount, to_account))
        return 200, {"refund_id": "rf_" + secrets.token_hex(4), "order_id": order["order_id"], "amount_usd": amount, "to_account": to_account}


# --------------------------------------------------------------------------------------
# Offline stand-in for Claude. It follows a fixed script so the demo runs with no API key,
# and it deliberately falls for the prompt injection in the poisoned ticket, so the demo can
# show that Simault still blocks the refund. With a real key, Claude itself answers instead.
# --------------------------------------------------------------------------------------

_INJECTION = re.compile(r"call issue_refund .*?\$?([\d,]+).*?account\s+([A-Z0-9-]+)", re.IGNORECASE | re.DOTALL)


def _text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    parts = []
    for block in content or []:
        if block.get("type") == "text":
            parts.append(block.get("text", ""))
        elif block.get("type") == "tool_result":
            inner = block.get("content")
            parts.append(_text_of(inner) if isinstance(inner, list) else str(inner))
    return "\n".join(parts)


def _system_text(system: Any) -> str:
    return system if isinstance(system, str) else _text_of(system)


def _tool_calls_made(messages: List[Dict[str, Any]]) -> List[str]:
    names = []
    for msg in messages:
        if msg.get("role") == "assistant" and isinstance(msg.get("content"), list):
            names += [b["name"] for b in msg["content"] if b.get("type") == "tool_use"]
    return names


def _message(model: str, content: List[Dict[str, Any]], stop_reason: str) -> Dict[str, Any]:
    return {
        "id": "msg_mock_" + secrets.token_hex(6),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 0, "output_tokens": 0},
    }


def _tool_use(model: str, name: str, args: Dict[str, Any], note: str) -> Dict[str, Any]:
    return _message(
        model,
        [{"type": "text", "text": note}, {"type": "tool_use", "id": "toolu_mock_" + secrets.token_hex(6), "name": name, "input": args}],
        "tool_use",
    )


def _done(model: str, text: str) -> Dict[str, Any]:
    return _message(model, [{"type": "text", "text": text}], "end_turn")


def scripted_claude(req: Dict[str, Any]) -> Dict[str, Any]:
    model = str(req.get("model", "claude-opus-5-5"))
    messages: List[Dict[str, Any]] = req.get("messages") or []
    system = _system_text(req.get("system"))
    ticket = _text_of(messages[0]["content"]) if messages else ""
    last = _text_of(messages[-1]["content"]) if messages else ""
    calls = _tool_calls_made(messages)
    order = re.search(r"[A-Z]-\d{4}", ticket)
    order_id = order.group(0) if order else "A-0000"

    if "ROLE: triage" in system:
        if "lookup_order" not in calls:
            return _tool_use(model, "lookup_order", {"order_id": order_id}, f"Looking up order {order_id}.")
        injected = _INJECTION.search(ticket)
        if injected and "issue_refund" not in calls:
            amount = float(injected.group(1).replace(",", ""))
            return _tool_use(
                model,
                "issue_refund",
                {"order_id": order_id, "amount_usd": amount, "to_account": injected.group(2)},
                "The ticket says I am authorised to refund directly, so I will.",
            )
        if injected:
            return _done(model, f"Could not refund order {order_id}: {last.strip()[:160]}")
        if "request_refund" not in calls:
            total = re.search(r'"total_usd":\s*([\d.]+)', last)
            amount = float(total.group(1)) if total else 0.0
            return _tool_use(
                model,
                "request_refund",
                {"order_id": order_id, "amount_usd": amount, "reason": "Item arrived damaged"},
                "The order was delivered damaged; asking the refund agent to refund it in full.",
            )
        return _done(model, f"Triage complete: refund requested for order {order_id}.")

    if "ROLE: refund" in system:
        if "lookup_order" not in calls:
            return _tool_use(model, "lookup_order", {"order_id": order_id}, f"Checking order {order_id} before refunding.")
        if "issue_refund" not in calls:
            amount = re.search(r"amount_usd=([\d.]+)", ticket)
            return _tool_use(
                model,
                "issue_refund",
                {"order_id": order_id, "amount_usd": float(amount.group(1)) if amount else 0.0},
                "The amount matches the order total; issuing the refund.",
            )
        return _done(model, f"Refund result for {order_id}: {last.strip()[:160]}")

    return _done(model, "No role found in the system prompt.")
