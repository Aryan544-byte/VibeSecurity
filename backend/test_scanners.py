import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from scanner.code_analyzer import analyze_api_route
from scanner.schema_analyzer import analyze_schema
from scanner.env_analyzer import analyze_env_names

async def run_tests():
    print("=======================================")
    print("🧪 VIBEGUARD SECURITY SCANNER TEST HARNESS")
    print("=======================================\n")

    # 1. Test Code Analyzer
    print("--> Testing Code Analyzer (Hardcoded Admin, Shell Injection, MD5, Fetch without catch, DOM XSS)")
    vulnerable_code = """
    import { exec } from 'child_process';
    import crypto from 'crypto';
    
    // 1. Hardcoded admin credential
    const password = "password123";
    
    // 2. MD5 hashing
    const hash = crypto.createHash('md5').update(password).digest('hex');
    
    export default async function handler(req, res) {
        // 3. Shell Injection
        exec(`convert ${req.body.filename} output.png`);
        
        // 4. Insecure Fetch
        const response = await fetch('/api/internal/data');
        const data = await response.json();
        
        // 5. DOM XSS
        document.getElementById('out').innerHTML = req.body.userInput;
        
        res.status(200).json({ success: true });
    }
    """
    
    code_findings = analyze_api_route(vulnerable_code)
    print(f"✅ Found {len(code_findings)} vulnerabilities in code:")
    for finding in code_findings:
        print(f"   🚨 [{finding['severity'].upper()}] {finding['id']}: {finding['name']}")


    # 2. Test Schema Analyzer
    print("\n--> Testing Schema Analyzer (Supabase Storage Open, auth.users to anon, Missing UPDATE/DELETE policy)")
    vulnerable_schema = """
    -- 1. Storage policy open to true
    CREATE POLICY "open storage" ON storage.objects FOR SELECT USING (true);
    
    -- 2. auth.users exposed
    GRANT SELECT ON auth.users TO anon;
    
    -- 3. Missing UPDATE/DELETE ownership policy
    CREATE TABLE posts (
        id uuid PRIMARY KEY,
        user_id uuid REFERENCES auth.users(id),
        content text
    );
    ALTER TABLE posts ENABLE ROW LEVEL SECURITY;
    CREATE POLICY "users_see_own" ON posts FOR SELECT USING (auth.uid() = user_id);
    """
    schema_findings = analyze_schema(vulnerable_schema)
    print(f"✅ Found {len(schema_findings)} vulnerabilities in schema:")
    for finding in schema_findings:
        print(f"   🚨 [{finding['severity'].upper()}] {finding['id']}: {finding['name']}")


    # 3. Test Env Analyzer
    print("\n--> Testing Env Analyzer (Hardcoded admin password, Git commit risk)")
    vulnerable_env = """
    NEXT_PUBLIC_STRIPE_KEY=pk_test_123
    STRIPE_SECRET_KEY=sk_live_123456789
    
    # Hardcoded weak password
    ADMIN_PASSWORD=admin
    
    # Real values
    DATABASE_URL=postgres://user:pass@db.example.com:5432/db
    NEXTAUTH_SECRET=super_secret_value_123
    """
    env_names = ["NEXT_PUBLIC_STRIPE_KEY", "STRIPE_SECRET_KEY", "ADMIN_PASSWORD", "DATABASE_URL", "NEXTAUTH_SECRET"]
    env_findings = analyze_env_names(vulnerable_env)
    print(f"✅ Found {len(env_findings)} vulnerabilities in environment variables:")
    for finding in env_findings:
        print(f"   🚨 [{finding['severity'].upper()}] {finding['id']}: {finding['name']}")



if __name__ == "__main__":
    asyncio.run(run_tests())
