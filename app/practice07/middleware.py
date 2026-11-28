"""Pure ASGI request boundary; logs safe metadata only."""
from time import perf_counter

from .context import CURRENT, new_request_context
from .events import Event
from .filelog import safe_emit


class SecurityLogMiddleware:
    def __init__(self, app, sink_provider):
        self.app = app
        self.sink_provider = sink_provider

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        context = new_request_context()
        context.sink = self.sink_provider()
        token = CURRENT.set(context)

        started = perf_counter()
        status = 500
        failed = False

        async def send_with_request_id(message):
            nonlocal status

            if message["type"] == "http.response.start":
                status = message["status"]

                headers = [
                    (name, value)
                    for name, value in message.get("headers", [])
                    if name.lower() != b"x-request-id"
                ]
                headers.append(
                    (b"x-request-id", context.request_id.encode("ascii"))
                )

                message = {**message, "headers": headers}

            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)

        except BaseException:
            failed = True
            raise

        finally:
            elapsed = max(0.0, (perf_counter() - started) * 1000)

            route_object = scope.get("route")
            route = getattr(route_object, "path", "<unmatched>")
            if not isinstance(route, str):
                route = "<unmatched>"

            method = scope.get("method", "UNKNOWN")
            if not isinstance(method, str):
                method = "UNKNOWN"

            common = {
                "request_id": context.request_id,
                "actor_id": context.actor_id,
                "role": context.role,
                "session_ref": context.session_ref,
                "method": method,
                "route": route,
                "status": status,
                "elapsed_ms": elapsed,
            }

            if failed or status >= 500:
                safe_emit(
                    context.sink,
                    Event("http.failed", "failure", **common),
                )
            else:
                if status in (403, 404):
                    safe_emit(
                        context.sink,
                        Event("access.denied", "denied", **common),
                    )
                elif status == 422:
                    safe_emit(
                        context.sink,
                        Event("input.rejected", "denied", **common),
                    )

                safe_emit(
                    context.sink,
                    Event("http.completed", "success", **common),
                )

            CURRENT.reset(token)