import uvicorn
from fastapi import FastAPI
from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from loguru import logger

from routes.acronis import VERSION
from routes.acronis import acronis_router
from utils import warn_once_about_insecure_tls

app = FastAPI(description="Copilot-Acronis-Module", version=VERSION)
app.include_router(acronis_router)


@app.exception_handler(RequestValidationError)
async def name_the_fields_only(request: Request, exc: RequestValidationError) -> JSONResponse:
    # FastAPI's default answer repeats the values it refused, and this body carries credentials.
    fields = sorted({str(error["loc"][-1]) for error in exc.errors() if error.get("loc")})
    return JSONResponse(status_code=422, content={"detail": f"Invalid request: {', '.join(fields)}"})


@app.get("/")
def hello():
    return {"message": "Acronis Module - We Made It!"}


if __name__ == "__main__":
    logger.add("debug.log", format="{time} {level} {message}", level="INFO", rotation="10 MB", compression="zip")
    warn_once_about_insecure_tls()
    logger.info("Starting SOCFortress Acronis Module Application")
    uvicorn.run(app, host="0.0.0.0", port=80)
