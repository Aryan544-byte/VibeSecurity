from pathlib import Path

SCHEMA = (Path(__file__).resolve().parent.parent / "frontend" / "supabase_schema.sql").read_text(encoding="utf-8")


def test_users_cannot_write_their_own_plan():
    profiles = SCHEMA[SCHEMA.index("create table if not exists public.profiles"):
                      SCHEMA.index("create table if not exists public.scan_history")]
    policies = [p for p in profiles.split(";") if "create policy" in p]
    assert policies and all("for select" in p for p in policies)
