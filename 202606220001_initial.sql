create extension if not exists pgcrypto;
create schema if not exists private;

create type public.app_role as enum ('owner', 'admin', 'hr', 'artist', 'manager', 'sub_label_manager', 'rights_admin', 'distribution', 'ar', 'release_ops', 'marketing', 'creative', 'production', 'finance', 'catalog', 'culture', 'network', 'sports', 'gaming', 'comedy');
create type public.artist_stage as enum ('development', 'active', 'paused');
create type public.release_type as enum ('single', 'ep', 'album', 'deluxe');
create type public.release_status as enum ('draft', 'submitted', 'rights_review', 'ready', 'scheduled', 'live', 'archived');
create type public.rights_status as enum ('needs_review', 'in_review', 'cleared', 'registered', 'blocked');
create type public.distribution_status as enum ('not_started', 'metadata_review', 'ready', 'delivered', 'live', 'returned', 'blocked');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null unique,
  full_name text not null,
  role public.app_role not null default 'artist',
  approved boolean not null default false,
  avatar_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.artists (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  legal_name text,
  genre text,
  stage public.artist_stage not null default 'development',
  bio text,
  profile_image_path text,
  created_by uuid references public.profiles(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.artist_memberships (
  artist_id uuid not null references public.artists(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  assigned_by uuid references public.profiles(id),
  created_at timestamptz not null default now(),
  primary key (artist_id, user_id)
);

create table public.releases (
  id uuid primary key default gen_random_uuid(),
  artist_id uuid not null references public.artists(id) on delete cascade,
  title text not null,
  release_type public.release_type not null default 'single',
  release_date date,
  status public.release_status not null default 'submitted',
  distribution_status public.distribution_status not null default 'not_started',
  rights_status public.rights_status not null default 'needs_review',
  upc text,
  isrc text,
  songwriter text,
  producer text,
  splits text,
  cover_art_path text,
  submitted_by uuid references public.profiles(id),
  estimated_streams bigint not null default 0 check (estimated_streams >= 0),
  royalty_rate numeric(12, 6) not null default 0.004 check (royalty_rate >= 0),
  estimated_royalty numeric(14, 2) not null default 0 check (estimated_royalty >= 0),
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.royalty_estimates (
  id uuid primary key default gen_random_uuid(),
  release_id uuid not null references public.releases(id) on delete cascade,
  platform text not null,
  streams bigint not null check (streams >= 0),
  rate_per_stream numeric(12, 6) not null check (rate_per_stream >= 0),
  gross_estimate numeric(14, 2) generated always as (round(streams * rate_per_stream, 2)) stored,
  period_start date,
  period_end date,
  created_by uuid not null references public.profiles(id),
  created_at timestamptz not null default now(),
  check (period_end is null or period_start is null or period_end >= period_start)
);

create index artist_memberships_user_idx on public.artist_memberships(user_id, artist_id);
create index releases_artist_idx on public.releases(artist_id, updated_at desc);
create index releases_workflow_idx on public.releases(rights_status, distribution_status);
create index royalty_estimates_release_idx on public.royalty_estimates(release_id, created_at desc);

create or replace function public.set_updated_at()
returns trigger language plpgsql as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

create trigger profiles_updated_at before update on public.profiles for each row execute function public.set_updated_at();
create trigger artists_updated_at before update on public.artists for each row execute function public.set_updated_at();
create trigger releases_updated_at before update on public.releases for each row execute function public.set_updated_at();

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer set search_path = ''
as $$
begin
  insert into public.profiles (id, email, full_name, role, approved)
  values (
    new.id,
    coalesce(new.email, new.id::text || '@pending.local'),
    coalesce(new.raw_user_meta_data ->> 'full_name', split_part(coalesce(new.email, 'Team Member'), '@', 1)),
    'artist'::public.app_role,
    false
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();

create or replace function private.current_role()
returns public.app_role
language sql stable security definer set search_path = ''
as $$
  select role from public.profiles where id = (select auth.uid()) and approved = true
$$;

create or replace function private.is_admin()
returns boolean
language sql stable security definer set search_path = ''
as $$
  select coalesce(private.current_role() in ('owner'::public.app_role, 'admin'::public.app_role), false)
$$;

create or replace function private.can_access_artist(target_artist_id uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select coalesce(
    private.is_admin()
    or exists (
      select 1 from public.artist_memberships
      where artist_id = target_artist_id and user_id = (select auth.uid())
    ),
    false
  )
$$;

grant usage on schema private to authenticated;
grant execute on function private.current_role() to authenticated;
grant execute on function private.is_admin() to authenticated;
grant execute on function private.can_access_artist(uuid) to authenticated;

alter table public.profiles enable row level security;
alter table public.artists enable row level security;
alter table public.artist_memberships enable row level security;
alter table public.releases enable row level security;
alter table public.royalty_estimates enable row level security;

create policy "profiles_read_self_or_admin" on public.profiles for select to authenticated
using ((select auth.uid()) = id or private.is_admin());

create policy "artists_read_assigned" on public.artists for select to authenticated
using (private.can_access_artist(id));
create policy "artists_admin_insert" on public.artists for insert to authenticated
with check (private.is_admin() and created_by = (select auth.uid()));
create policy "artists_admin_update" on public.artists for update to authenticated
using (private.is_admin()) with check (private.is_admin());
create policy "artists_admin_delete" on public.artists for delete to authenticated
using (private.is_admin());

create policy "memberships_read_self_or_admin" on public.artist_memberships for select to authenticated
using (user_id = (select auth.uid()) or private.is_admin());
create policy "memberships_admin_insert" on public.artist_memberships for insert to authenticated
with check (private.is_admin());
create policy "memberships_admin_update" on public.artist_memberships for update to authenticated
using (private.is_admin()) with check (private.is_admin());
create policy "memberships_admin_delete" on public.artist_memberships for delete to authenticated
using (private.is_admin());

create policy "releases_read_assigned" on public.releases for select to authenticated
using (private.can_access_artist(artist_id));
create policy "releases_submit_assigned" on public.releases for insert to authenticated
with check (private.can_access_artist(artist_id) and submitted_by = (select auth.uid()));
create policy "releases_workflow_update" on public.releases for update to authenticated
using (
  private.can_access_artist(artist_id)
  and private.current_role() in ('owner'::public.app_role, 'admin'::public.app_role, 'manager'::public.app_role, 'rights_admin'::public.app_role, 'distribution'::public.app_role)
)
with check (private.can_access_artist(artist_id));
create policy "releases_admin_delete" on public.releases for delete to authenticated
using (private.is_admin());

create policy "royalties_read_assigned" on public.royalty_estimates for select to authenticated
using (exists (select 1 from public.releases r where r.id = release_id and private.can_access_artist(r.artist_id)));
create policy "royalties_create_assigned" on public.royalty_estimates for insert to authenticated
with check (
  created_by = (select auth.uid())
  and private.current_role() in ('owner'::public.app_role, 'admin'::public.app_role, 'artist'::public.app_role, 'manager'::public.app_role, 'finance'::public.app_role)
  and exists (select 1 from public.releases r where r.id = release_id and private.can_access_artist(r.artist_id))
);
create policy "royalties_admin_delete" on public.royalty_estimates for delete to authenticated
using (private.is_admin());

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('cover-art', 'cover-art', false, 10485760, array['image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do update set public = false, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

create policy "cover_art_read_assigned" on storage.objects for select to authenticated
using (bucket_id = 'cover-art' and private.can_access_artist(((storage.foldername(name))[1])::uuid));
create policy "cover_art_upload_assigned" on storage.objects for insert to authenticated
with check (bucket_id = 'cover-art' and private.can_access_artist(((storage.foldername(name))[1])::uuid));
create policy "cover_art_update_assigned" on storage.objects for update to authenticated
using (bucket_id = 'cover-art' and private.can_access_artist(((storage.foldername(name))[1])::uuid))
with check (bucket_id = 'cover-art' and private.can_access_artist(((storage.foldername(name))[1])::uuid));
create policy "cover_art_delete_admin" on storage.objects for delete to authenticated
using (bucket_id = 'cover-art' and private.is_admin());

grant select on public.profiles to authenticated;
grant select, insert, update, delete on public.artists to authenticated;
grant select, insert, update, delete on public.artist_memberships to authenticated;
grant select, insert, update, delete on public.releases to authenticated;
grant select, insert, delete on public.royalty_estimates to authenticated;
