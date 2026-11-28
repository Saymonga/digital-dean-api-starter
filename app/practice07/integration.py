
"""Fail-closed integration into the same P6 application."""
from contextlib import asynccontextmanager

from fastapi import FastAPI

from .events import Event
from .filelog import EventSink, safe_emit
from .settings import LogSettings, get_log_settings
from .middleware import SecurityLogMiddleware


def install_practice07(
    app: FastAPI,
    *,
    log_settings: LogSettings | None = None,
    sink: EventSink | None = None,
) -> None:
    if not getattr(app.state, "practice06_installed", False):
        raise RuntimeError("practice 6 must be installed first")

    if getattr(app.state, "practice07_installed", False):
        raise RuntimeError("practice 7 is already installed")

    settings = log_settings if log_settings is not None else get_log_settings()
    event_sink = sink if sink is not None else EventSink(settings)

    old_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application):
        # TestClient may start the same app more than once.
        # A sink closed by the previous lifespan must be recreated.
        current_sink = application.state.practice07_sink

        if current_sink.closed:
            current_sink = EventSink(
                application.state.practice07_log_settings
            )
            application.state.practice07_sink = current_sink

        try:
            async with old_lifespan(application):
                if not safe_emit(
                    application.state.practice07_sink,
                    Event("app.started", "success"),
                ):
                    raise RuntimeError("security logging unavailable")

                try:
                    yield
                finally:
                    safe_emit(
                        application.state.practice07_sink,
                        Event("app.stopped", "success"),
                    )
        finally:
            application.state.practice07_sink.close()

    try:
        app.state.practice07_sink = event_sink
        app.state.practice07_log_settings = settings

        app.add_middleware(
            SecurityLogMiddleware,
            sink_provider=lambda: app.state.practice07_sink,
        )

        app.router.lifespan_context = lifespan
        app.version = "0.7.0"
        app.openapi_schema = None
        app.state.practice07_installed = True

    except Exception:
        event_sink.close()
        raise
