import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "backend")]

# Tests must never use real credentials from backend/.env. load_dotenv does not
# override variables that already exist, so blank them before the app imports.
for name in ("RESEND_API_KEY", "GROQ_API_KEY", "LEMON_SQUEEZY_API_KEY",
             "LEMON_SQUEEZY_WEBHOOK_SECRET", "SUPABASE_URL", "SUPABASE_ANON_KEY",
             "SUPABASE_SERVICE_ROLE_KEY", "VITE_SUPABASE_URL", "VITE_SUPABASE_ANON_KEY",
             "AI_ADMIN_TOKEN", "ALLOW_PRIVATE_SCAN_TARGETS", "MODEL_SERVICE_URL", "MODEL_SERVICE_TOKEN"):
    os.environ[name] = ""

# Tests do not load the real trained model; its own tests replace it
os.environ["CODE_MODEL_ENABLED"] = "0"
