create table public.artist_contact_info (
  artist_id uuid primary key references public.artists(id) on delete cascade,
  artist_email text,
  artist_phone text,
  manager_name text,
  manager_email text,
  manager_phone text,
  emergency_contact text,
  mailing_address text,
  preferred_contact text,
  instagram text,
  tiktok text,
  website text,
  updated_by uuid not null references public.profiles(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.artist_contracts (
  id uuid primary key default gen_random_uuid(),
  artist_id uuid not null references public.artists(id) on delete cascade,
  title text not null,
  contract_type text not null default 'other' check (contract_type in ('artist_agreement', 'distribution', 'management', 'producer', 'license', 'nda', 'other')),
  status text not null default 'draft' check (status in ('draft', 'review', 'sent', 'signed', 'expired', 'terminated')),
  counterparty text,
  effective_date date,
  expiration_date date,
  file_path text not null,
  notes text,
  uploaded_by uuid not null references public.profiles(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (expiration_date is null or effective_date is null or expiration_date >= effective_date)
);

create index artist_contracts_artist_status_idx on public.artist_contracts(artist_id, status, expiration_date);
create trigger artist_contact_updated_at before update on public.artist_contact_info for each row execute function public.set_updated_at();
create trigger artist_contracts_updated_at before update on public.artist_contracts for each row execute function public.set_updated_at();
alter table public.artist_contact_info enable row level security;
alter table public.artist_contracts enable row level security;

create policy "artist_contact_read_assigned" on public.artist_contact_info for select to authenticated using (private.can_access_artist(artist_id));
create policy "artist_contact_create_assigned" on public.artist_contact_info for insert to authenticated with check (private.can_access_artist(artist_id) and updated_by = (select auth.uid()));
create policy "artist_contact_update_assigned" on public.artist_contact_info for update to authenticated using (private.can_access_artist(artist_id)) with check (private.can_access_artist(artist_id) and updated_by = (select auth.uid()));
create policy "artist_contracts_read_assigned" on public.artist_contracts for select to authenticated using (private.can_access_artist(artist_id));
create policy "artist_contracts_create_assigned" on public.artist_contracts for insert to authenticated with check (private.can_access_artist(artist_id) and uploaded_by = (select auth.uid()));
create policy "artist_contracts_update_assigned" on public.artist_contracts for update to authenticated using (private.can_access_artist(artist_id)) with check (private.can_access_artist(artist_id));
create policy "artist_contracts_delete_assigned" on public.artist_contracts for delete to authenticated using (private.can_access_artist(artist_id));

grant select, insert, update on public.artist_contact_info to authenticated;
grant select, insert, update, delete on public.artist_contracts to authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('artist-contracts', 'artist-contracts', false, 20971520, array['application/pdf', 'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'])
on conflict (id) do update set public = false, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

create policy "artist_contract_files_read" on storage.objects for select to authenticated
using (bucket_id = 'artist-contracts' and private.can_access_artist(((storage.foldername(name))[1])::uuid));
create policy "artist_contract_files_upload" on storage.objects for insert to authenticated
with check (bucket_id = 'artist-contracts' and private.can_access_artist(((storage.foldername(name))[1])::uuid));
create policy "artist_contract_files_delete" on storage.objects for delete to authenticated
using (bucket_id = 'artist-contracts' and private.can_access_artist(((storage.foldername(name))[1])::uuid));
