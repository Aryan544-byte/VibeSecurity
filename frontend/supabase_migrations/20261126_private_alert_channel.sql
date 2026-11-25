-- Run once in the Supabase SQL editor.
-- A signed-in user may only RECEIVE alerts on their own channel. There is no
-- insert policy, so browsers cannot send; the backend uses the service role.
drop policy if exists "Users receive own incidents" on realtime.messages;
create policy "Users receive own incidents"
  on realtime.messages for select to authenticated
  using (
    realtime.messages.extension = 'broadcast'
    and realtime.topic() = 'incidents:' || (select auth.uid())::text
  );
