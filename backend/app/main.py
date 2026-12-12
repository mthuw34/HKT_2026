from fastapi import FastAPI, APIRouter, Depends, Request, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.models import AnalyzeRequest, Verdict, ReportRequest
from app.security.auth import router as auth_router, require_user
from app.security.ratelimit import limiter
from app.pipeline.orchestrator import Orchestrator

class BodyLimitMiddleware:
    def __init__(self,app,limit=6*1024*1024):
        self.app=app; self.limit=limit
    async def __call__(self,scope,receive,send):
        if scope["type"]!="http":
            return await self.app(scope,receive,send)
        chunks=[]; size=0
        while True:
            message=await receive()
            if message["type"]=="http.disconnect": return
            size+=len(message.get("body",b""))
            if size>self.limit:
                return await JSONResponse({"detail":"Body vượt quá 6 MB"},status_code=413)(scope,receive,send)
            chunks.append(message)
            if not message.get("more_body",False): break
        async def replay():
            if chunks: return chunks.pop(0)
            return await receive()
        await self.app(scope,replay,send)

def create_app(orchestrator=None):
    app=FastAPI(title="FamilyShield")
    app.add_middleware(BodyLimitMiddleware)
    app.state.orchestrator=orchestrator or Orchestrator()
    app.include_router(auth_router)
    router=APIRouter(prefix="/v1")
    @app.exception_handler(RequestValidationError)
    async def validation_error(request,exc):
        # Pydantic's default error response can echo sensitive input.
        return JSONResponse({"detail":[{"loc":list(e["loc"]),"type":e["type"],"msg":"Dữ liệu không hợp lệ"} for e in exc.errors()]},status_code=422)
    @router.get("/health")
    async def health(): return {"status":"ok"}
    @router.post("/analyze",response_model=Verdict)
    async def analyze(body:AnalyzeRequest,request:Request,user:str=Depends(require_user)):
        limiter.check("analyze-user:"+user,30)
        limiter.check("analyze-ip:"+request.client.host,30)
        return await app.state.orchestrator.analyze(body)
    @router.post("/report")
    async def report(body:ReportRequest,request:Request,user:str=Depends(require_user)):
        limiter.check("report-user:"+user,30)
        limiter.check("report-ip:"+request.client.host,30)
        from starlette.concurrency import run_in_threadpool
        accepted=await run_in_threadpool(app.state.orchestrator.db.add_reports,[i.model_dump() for i in body.indicators])
        return {"accepted":accepted}
    app.include_router(router)
    return app

app=create_app()
