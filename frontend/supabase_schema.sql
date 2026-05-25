-- ============================================================
-- VibeGuard Supabase Schema
-- Run this in your Supabase SQL Editor
-- ============================================================

-- PROFILES TABLE
-- Stores plan info for paid users only.
-- A user with no row here is treated as "free".
create table if not exists public.profiles (
  id uuid references auth.users(id) on delete cascade primary key,
  email text not null,
  plan text not null default 'pro' check (plan in ('pro', 'enterprise')),
  plan_period text check (plan_period in ('monthly', 'yearly')),
  stripe_customer_id text,
  stripe_subscription_id text,
  created_at timestamptz default now(),
  updated_at timestamptz default now()
);

-- RLS: users can only read/update their own profile
alter table public.profiles enable row level security;

create policy "Users can view own profile"
  on public.profiles for select
  using (auth.uid() = id);

create policy "Users can update own profile"
  on public.profiles for update
  using (auth.uid() = id);

-- Service role can insert (used by backend webhook)
create policy "Service role can insert profiles"
  on public.profiles for insert
  with check (true);

-- SCAN HISTORY TABLE
-- Stores scans for Pro/Enterprise users.
create table if not exists public.scan_history (
  id uuid default gen_random_uuid() primary key,
  user_id uuid references public.profiles(id) on delete cascade not null,
  scan_result jsonb not null,
  scan_name text,
  created_at timestamptz default now()
);

alter table public.scan_history enable row level security;

create policy "Users can manage own scans"
  on public.scan_history for all
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

-- Index for fast lookups
create index if not exists scan_history_user_id_created_at
  on public.scan_history(user_id, created_at desc);

-- Auto-update updated_at on profiles
create or replace function public.handle_updated_at()
returns trigger as $$
begin
  new.updated_at = now();
  return new;
end;
$$ language plpgsql;

create trigger profiles_updated_at
  before update on public.profiles
  for each row execute procedure public.handle_updated_at();
