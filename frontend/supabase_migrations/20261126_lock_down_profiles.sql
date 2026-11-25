-- Run once in the Supabase SQL editor on an existing database.
-- Closes the hole that let any user give themselves a paid plan.
drop policy if exists "Users can update own profile" on public.profiles;
drop policy if exists "Service role can insert profiles" on public.profiles;

alter table public.profiles drop constraint if exists profiles_plan_check;
alter table public.profiles add constraint profiles_plan_check
  check (plan in ('free', 'pro', 'enterprise'));

alter table public.profiles drop constraint if exists profiles_plan_period_check;
alter table public.profiles add constraint profiles_plan_period_check
  check (plan_period in ('monthly', 'yearly', '1week'));

-- Review who currently has a paid plan; remove any you do not recognise.
select id, email, plan, plan_period, stripe_subscription_id, created_at
from public.profiles
order by created_at desc;
