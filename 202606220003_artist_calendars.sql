create table public.artist_calendar_events (
  id uuid primary key default gen_random_uuid(),
  artist_id uuid not null references public.artists(id) on delete cascade,
  title text not null,
  event_type text not null default 'availability' check (event_type in ('availability', 'session', 'release', 'content', 'meeting', 'travel', 'deadline', 'unavailable')),
  starts_at timestamptz not null,
  ends_at timestamptz,
  location text,
  notes text,
  created_by uuid not null references public.profiles(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (ends_at is null or ends_at >= starts_at)
);

create index artist_calendar_artist_start_idx on public.artist_calendar_events(artist_id, starts_at);
create trigger artist_calendar_updated_at before update on public.artist_calendar_events for each row execute function public.set_updated_at();
alter table public.artist_calendar_events enable row level security;

create policy "artist_calendar_read_assigned" on public.artist_calendar_events for select to authenticated
using (private.can_access_artist(artist_id));
create policy "artist_calendar_create_assigned" on public.artist_calendar_events for insert to authenticated
with check (private.can_access_artist(artist_id) and created_by = (select auth.uid()));
create policy "artist_calendar_update_assigned" on public.artist_calendar_events for update to authenticated
using (private.can_access_artist(artist_id)) with check (private.can_access_artist(artist_id));
create policy "artist_calendar_delete_assigned" on public.artist_calendar_events for delete to authenticated
using (private.can_access_artist(artist_id));

grant select, insert, update, delete on public.artist_calendar_events to authenticated;
