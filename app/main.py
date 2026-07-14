from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import config, db, webauthn_routes, weak_routes

app = FastAPI(title=config.RP_NAME)
app.add_middleware(SessionMiddleware, secret_key=config.SESSION_SECRET)
app.mount("/static", StaticFiles(directory=str(config.BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(config.BASE_DIR / "templates"))

app.include_router(webauthn_routes.router)
app.include_router(weak_routes.router)


@app.on_event("startup")
def on_startup():
    db.init_db()


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(request, "index.html")


@app.get("/webauthn-demo", response_class=HTMLResponse)
def webauthn_demo(request: Request):
    return templates.TemplateResponse(request, "webauthn.html")


@app.get("/weak-demo", response_class=HTMLResponse)
def weak_demo(request: Request):
    return templates.TemplateResponse(request, "weak.html")


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    user = request.session.get("user")
    method = request.session.get("auth_method")
    return templates.TemplateResponse(
        request, "dashboard.html", {"user": user, "method": method}
    )


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return {"ok": True}
