// Example code shown as text in the UI: insecure samples and fix examples.
// Never executed. CI skips this file because it matches the rules by design.
export const CODE_SAMPLES = [
  {
    label: "SQLi + Missing Auth",
    code: `export default async function handler(req, res) {\n  const query = "SELECT * FROM users WHERE id=" + req.query.id;\n  db.query(query);\n}`,
  },
  {
    label: "SSRF + Path Traversal",
    code: `app.get('/download', async (req, res) => {\n  const file = fs.readFileSync(req.query.path);\n  const data = await fetch(req.body.webhookUrl);\n});`,
  },
  {
    label: "DOM XSS + Exposed Key",
    code: `const key = "sk-proj-8923482394823948";\nelement.innerHTML = req.body.userInput;\nlocalStorage.setItem("token", jwt);`,
  },
];

// Security remediation knowledgebase for detected CWEs
export const CWE_INFO: Record<
  string,
  {
    name: string;
    impact: string;
    suggestedFix: string;
    docsUrl: string;
  }
> = {
  "CWE-306": {
    name: "Missing Authentication for Critical Function",
    impact: "Unauthenticated actors can directly invoke this endpoint to read, tamper with, or delete sensitive data without providing any user session or JWT token.",
    suggestedFix: `// Add authentication check at handler entrypoint:
import { supabase } from '@/lib/supabase';

export default async function handler(req, res) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  const { data: { user }, error } = await supabase.auth.getUser(token);
  
  if (error || !user) {
    return res.status(401).json({ error: 'Unauthorized: Valid authentication session required' });
  }

  // Safe to proceed with authenticated user context
  return res.status(200).json({ status: 'ok', userId: user.id });
}`,
    docsUrl: "https://cwe.mitre.org/data/definitions/306.html",
  },
  "CWE-89": {
    name: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    impact: "Raw concatenation of untrusted input into query strings allows malicious actors to alter query logic, bypass logins, extract complete databases, or execute destructive commands.",
    suggestedFix: `// WRONG: Insecure concatenation:
// const query = "SELECT * FROM users WHERE id = '" + req.query.id + "'";

// SAFE: Parameterized query via prepared statements or ORM:
const { data, error } = await supabase
  .from('users')
  .select('*')
  .eq('id', req.query.id)
  .single();

if (error) throw error;
return res.status(200).json({ user: data });`,
    docsUrl: "https://cwe.mitre.org/data/definitions/89.html",
  },
  "CWE-78": {
    name: "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    impact: "User input supplied directly to child_process.exec() or os.system() permits execution of arbitrary shell commands with server-level privileges, risking total host compromise.",
    suggestedFix: `// WRONG: child_process.exec(\`convert \${req.body.file}\`);

// SAFE: Use execFile or spawn with array arguments, never raw shell:
import { execFile } from 'node:child_process';
const safeFilename = path.basename(req.body.file);
execFile('convert', [safeFilename, 'output.png'], (error, stdout) => {
  // handle result
});`,
    docsUrl: "https://cwe.mitre.org/data/definitions/78.html",
  },
  "CWE-798": {
    name: "Use of Hard-coded Credentials or API Keys",
    impact: "Hardcoded secret keys committed to git repositories are immediately harvested by automated bots, compromising cloud infrastructure, databases, and third-party SaaS services.",
    suggestedFix: `// WRONG: const apiKey = "sk-live-123456789";

// SAFE: Read from environment variables, never committed to git:
const apiKey = process.env.API_SECRET_KEY;
if (!apiKey) {
  throw new Error("Missing required API_SECRET_KEY environment variable");
}`,
    docsUrl: "https://cwe.mitre.org/data/definitions/798.html",
  },
  "CWE-918": {
    name: "Server-Side Request Forgery (SSRF)",
    impact: "Accepting arbitrary URLs to fetch from the server allows attackers to probe private internal networks, reach cloud metadata services (169.254.169.254), and access intranet resources.",
    suggestedFix: `// Validate target URL against strict whitelist:
const parsed = new URL(req.body.targetUrl);
const ALLOWED_HOSTS = ['api.github.com', 'api.stripe.com'];

if (!ALLOWED_HOSTS.includes(parsed.hostname)) {
  return res.status(400).json({ error: 'Disallowed host target' });
}`,
    docsUrl: "https://cwe.mitre.org/data/definitions/918.html",
  },
  "CWE-312": {
    name: "Cleartext Storage of Sensitive Information",
    impact: "Storing JWTs, session tokens, or personal identifiers in unencrypted localStorage exposes them to XSS token theft through third-party scripts.",
    suggestedFix: `// Store auth tokens in HttpOnly, Secure, SameSite cookies:
res.setHeader('Set-Cookie', serialize('token', jwt, {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'strict',
  path: '/',
}));`,
    docsUrl: "https://cwe.mitre.org/data/definitions/312.html",
  },
};
