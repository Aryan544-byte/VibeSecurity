from fastapi import FastAPI, Request, Response
import uvicorn

app = FastAPI(title="Mock Vulnerable Target")

# 1. Main HTML & Bundle
@app.get("/")
def index():
    return Response(
        content='<html><body><h1>Vulnerable App</h1><script src="/bundle.js"></script></body></html>',
        media_type="text/html"
    )

@app.get("/bundle.js")
def bundle():
    # Includes fake AI secrets and Firebase/Supabase config
    js_code = """
    console.log("App loaded");
    const NEXT_PUBLIC_STRIPE_SECRET_KEY = "sk_live_abcdef1234567890abcdef1234567890abcdef";
    const VITE_AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";
    
    const firebaseConfig = {
        projectId: "test-vulnerable-project",
        storageBucket: "test-vulnerable-bucket.appspot.com"
    };
    
    const supabase = createClient('https://vulnerable-test.supabase.co', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.mock_anon_key.signature');
    
    fetch('/api/data');
    fetch('/graphql');
    """
    return Response(content=js_code, media_type="application/javascript")

# 2. Source Map Exposure
@app.head("/bundle.js.map")
@app.get("/bundle.js.map")
def source_map():
    return {"version": 3, "sources": ["index.tsx"], "mappings": "AACA"}

# 3. Common Path Exposure (.env leak)
@app.get("/.env")
def exposed_env():
    return Response(content="DATABASE_URL=postgres://root:supersecret@localhost:5432/db\nAPI_KEY=12345", media_type="text/plain")

# 4. CORS Misconfiguration Reflection
@app.options("/api/data")
@app.get("/api/data")
def cors_vulnerable(request: Request):
    origin = request.headers.get("Origin", "*")
    headers = {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Credentials": "true",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
    }
    return Response(content='{"status": "ok", "data": "sensitive_user_data"}', headers=headers)

# 5. GraphQL Introspection
@app.post("/graphql")
async def graphql_endpoint(request: Request):
    body = await request.body()
    # Simple check to see if it's an introspection query
    if b'__schema' in body:
        return {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}}
    return {"data": "No introspection requested"}


if __name__ == "__main__":
    print("Starting deliberately vulnerable test server on port 9999...")
    print("Go to your VibeSecurity UI and scan: http://localhost:9999")
    uvicorn.run(app, host="0.0.0.0", port=9999)
