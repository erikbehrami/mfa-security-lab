from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .push_api import router as push_router
from .rp_api import router as rp_router
from .settings import get_settings

settings = get_settings()


def _base_app(title: str, allowed_origins: list[str]) -> FastAPI:
    app = FastAPI(title=title, version="0.2.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    return app


def _attach_frontend(app: FastAPI) -> None:
    dist = settings.frontend_dist
    assets = dist / "assets"
    if assets.exists():
        app.mount("/assets", StaticFiles(directory=assets), name=f"assets-{app.title}")

    @app.get("/phishing", include_in_schema=False)
    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        path = dist / "index.html"
        if not path.exists():
            raise RuntimeError("Frontend is not built. Run task build.")
        return FileResponse(path)


rp_app = _base_app(
    "MFA Security Lab - Target Application",
    [
        "http://rp.localhost:8000",
        "http://lab.localhost:8001",
        "http://127.0.0.1:8000",
        "http://127.0.0.1:8001",
    ],
)
rp_app.include_router(rp_router)
rp_app.include_router(push_router)
_attach_frontend(rp_app)

# Imported lazily so the measurement/attack layer remains separate from the target.
from .experiment_api import router as experiment_router  # noqa: E402

lab_app = _base_app(
    "MFA Security Lab - Security Lab",
    ["http://lab.localhost:8001", "http://127.0.0.1:8001"],
)
lab_app.include_router(experiment_router)
_attach_frontend(lab_app)
