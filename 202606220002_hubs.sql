alter type public.app_role add value if not exists 'hr';
alter type public.app_role add value if not exists 'sub_label_manager';
alter type public.app_role add value if not exists 'ar';
alter type public.app_role add value if not exists 'release_ops';
alter type public.app_role add value if not exists 'marketing';
alter type public.app_role add value if not exists 'creative';
alter type public.app_role add value if not exists 'production';
alter type public.app_role add value if not exists 'catalog';
alter type public.app_role add value if not exists 'culture';
alter type public.app_role add value if not exists 'network';
alter type public.app_role add value if not exists 'sports';
alter type public.app_role add value if not exists 'gaming';
alter type public.app_role add value if not exists 'comedy';

create table public.hub_tasks (
  id uuid primary key default gen_random_uuid(),
  hub_key text not null,
  title text not null,
  description text,
  artist_id uuid references public.artists(id) on delete set null,
  assigned_to uuid constraint hub_tasks_assigned_to_fkey references public.profiles(id) on delete set null,
  created_by uuid not null references public.profiles(id),
  priority text not null default 'normal' check (priority in ('low', 'normal', 'high', 'critical')),
  status text not null default 'todo' check (status in ('todo', 'in_progress', 'waiting', 'done')),
  due_date date,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index hub_tasks_hub_status_idx on public.hub_tasks(hub_key, status, due_date);
create index hub_tasks_assigned_idx on public.hub_tasks(assigned_to, status);
create index hub_tasks_artist_idx on public.hub_tasks(artist_id, status);
create trigger hub_tasks_updated_at before update on public.hub_tasks for each row execute function public.set_updated_at();

create or replace function private.can_access_hub(target_hub text)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select coalesce(
    private.current_role()::text in ('owner', 'admin')
    or (private.current_role()::text = 'hr' and target_hub = 'hr')
    or (private.current_role()::text = 'manager' and target_hub in ('manager', 'catalog', 'release-ops'))
    or (private.current_role()::text = 'artist' and target_hub = 'catalog')
    or (private.current_role()::text = 'sub_label_manager' and target_hub = 'sub-labels')
    or (private.current_role()::text = 'rights_admin' and target_hub in ('mrla', 'rights'))
    or (private.current_role()::text = 'distribution' and target_hub = 'release-ops')
    or (private.current_role()::text = 'ar' and target_hub = 'ar')
    or (private.current_role()::text = 'release_ops' and target_hub = 'release-ops')
    or (private.current_role()::text = 'marketing' and target_hub = 'marketing')
    or (private.current_role()::text = 'creative' and target_hub = 'creative')
    or (private.current_role()::text = 'production' and target_hub in ('production', 'creative', 'movies', 'podcast'))
    or (private.current_role()::text = 'finance' and target_hub = 'finance')
    or (private.current_role()::text = 'catalog' and target_hub = 'catalog')
    or (private.current_role()::text = 'culture' and target_hub in ('culture', 'district-rotation', 'movies', 'podcast'))
    or (private.current_role()::text = 'network' and target_hub in ('network', 'sports', 'sports-stats', 'gaming', 'comedy'))
    or (private.current_role()::text = 'sports' and target_hub in ('sports', 'sports-stats'))
    or (private.current_role()::text = 'gaming' and target_hub = 'gaming')
    or (private.current_role()::text = 'comedy' and target_hub = 'comedy'),
    false
  )
$$;

grant execute on function private.can_access_hub(text) to authenticated;
alter table public.hub_tasks enable row level security;

create policy "hub_tasks_read_role_or_assignee" on public.hub_tasks for select to authenticated
using (private.can_access_hub(hub_key) or assigned_to = (select auth.uid()));
create policy "hub_tasks_create_in_own_hub" on public.hub_tasks for insert to authenticated
with check (private.can_access_hub(hub_key) and created_by = (select auth.uid()));
create policy "hub_tasks_update_role_or_assignee" on public.hub_tasks for update to authenticated
using (private.can_access_hub(hub_key) or assigned_to = (select auth.uid()))
with check (private.can_access_hub(hub_key) or assigned_to = (select auth.uid()));
create policy "hub_tasks_admin_delete" on public.hub_tasks for delete to authenticated
using (private.is_admin());

grant select, insert, update, delete on public.hub_tasks to authenticated;
