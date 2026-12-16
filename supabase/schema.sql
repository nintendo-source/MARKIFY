-- MARKIFY production schema for Supabase. Run once in Supabase SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
create or replace function public.is_store_admin()
returns boolean language sql stable security definer set search_path = public
as $$ select exists(select 1 from public.admins where user_id = auth.uid()); $$;
revoke all on function public.is_store_admin() from public;
grant execute on function public.is_store_admin() to anon, authenticated;

create table if not exists public.categories (
  id uuid primary key default gen_random_uuid(), name text not null unique check (char_length(name) between 1 and 60),
  sort_order integer not null default 0, created_at timestamptz not null default now()
);
create table if not exists public.products (
  id uuid primary key default gen_random_uuid(), name text not null check(char_length(name) between 1 and 120),
  description text not null default '', price numeric(12,2) not null check(price >= 0), stock_quantity integer not null default 0 check(stock_quantity >= 0),
  category_id uuid references public.categories(id) on delete restrict, image_url text, badge text, is_active boolean not null default true,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create index if not exists products_active_idx on public.products(is_active,created_at desc);
create table if not exists public.store_settings (
  id integer primary key check(id=1), settings jsonb not null default '{}'::jsonb, updated_at timestamptz not null default now()
);
insert into public.store_settings(id,settings) values(1,'{
 "store_name":"MARKIFY","announcement":"A considered collection. A better everyday.",
 "hero_eyebrow":"THE MARKIFY EDIT","hero_title_html":"Less, but<br><em>better.</em>",
 "hero_text":"Thoughtfully selected essentials for people who appreciate the details.","hero_button":"Explore collection",
 "story_text":"MARKIFY is built around the belief that the best finds don’t need to shout. Explore a considered collection, clear pricing and a personal shopping experience.",
 "footer_description":"A considered collection for everyday living.","currency_symbol":"৳","accent_color":"#c9a77a","ink_color":"#171717",
 "payment_methods":[{"id":"bkash","name":"bKash","enabled":true,"instructions":"Send the order total to the bKash merchant/personal number provided by the store. Add your transaction ID before submitting."},{"id":"card","name":"Card payment (manual arrangement)","enabled":true,"instructions":"Contact the store to arrange a card payment through its approved payment terminal or payment link. Never send card numbers or CVV in this form."}]
}'::jsonb) on conflict(id) do nothing;

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(), order_number text not null unique default ('MK-' || upper(substr(encode(gen_random_bytes(5),'hex'),1,10))),
  customer_name text not null check(char_length(customer_name) between 1 and 100), phone text not null check(char_length(phone) between 3 and 30),
  email text, address text not null check(char_length(address) between 1 and 500), payment_method text not null,
  payment_reference text, note text, items jsonb not null, total_amount numeric(12,2) not null default 0,
  status text not null default 'pending' check(status in ('pending','confirmed','processing','shipped','completed','cancelled')),
  payment_status text not null default 'unverified' check(payment_status in ('unverified','verified')),
  created_at timestamptz not null default now()
);
create index if not exists orders_created_idx on public.orders(created_at desc);

-- Recalculate price and validate stock on the database, not in the browser.
create or replace function public.validate_markify_order()
returns trigger language plpgsql security definer set search_path=public
as $$
declare item jsonb; prod public.products%rowtype; qty integer; computed_total numeric(12,2):=0; clean_items jsonb:='[]'::jsonb;
begin
  if jsonb_typeof(new.items) <> 'array' or jsonb_array_length(new.items)=0 or jsonb_array_length(new.items)>30 then raise exception 'Invalid order items'; end if;
  for item in select value from jsonb_array_elements(new.items) loop
    begin qty := (item->>'quantity')::integer; exception when others then raise exception 'Invalid quantity'; end;
    if qty<1 or qty>25 then raise exception 'Invalid quantity'; end if;
    select * into prod from public.products where id=(item->>'id')::uuid and is_active=true for update;
    if not found then raise exception 'A product is no longer available'; end if;
    if prod.stock_quantity<qty then raise exception 'Insufficient stock for %',prod.name; end if;
    computed_total:=computed_total+(prod.price*qty);
    clean_items:=clean_items||jsonb_build_array(jsonb_build_object('id',prod.id,'name',prod.name,'unit_price',prod.price,'quantity',qty));
  end loop;
  new.items:=clean_items;new.total_amount:=computed_total;return new;
end; $$;
drop trigger if exists orders_validate_before_insert on public.orders;
create trigger orders_validate_before_insert before insert on public.orders for each row execute function public.validate_markify_order();
create or replace function public.reduce_markify_stock()
returns trigger language plpgsql security definer set search_path=public
as $$ declare item jsonb; begin for item in select value from jsonb_array_elements(new.items) loop update public.products set stock_quantity=stock_quantity-(item->>'quantity')::integer,updated_at=now() where id=(item->>'id')::uuid; end loop; return new; end; $$;
drop trigger if exists orders_reduce_stock_after_insert on public.orders;
create trigger orders_reduce_stock_after_insert after insert on public.orders for each row execute function public.reduce_markify_stock();

alter table public.admins enable row level security;
alter table public.categories enable row level security;
alter table public.products enable row level security;
alter table public.store_settings enable row level security;
alter table public.orders enable row level security;

drop policy if exists "admins can read own admin record" on public.admins;
create policy "admins can read own admin record" on public.admins for select to authenticated using(user_id=auth.uid());
drop policy if exists "public reads categories" on public.categories;
create policy "public reads categories" on public.categories for select to anon,authenticated using(true);
drop policy if exists "admins manage categories" on public.categories;
create policy "admins manage categories" on public.categories for all to authenticated using(public.is_store_admin()) with check(public.is_store_admin());
drop policy if exists "public reads active products" on public.products;
create policy "public reads active products" on public.products for select to anon,authenticated using(is_active=true or public.is_store_admin());
drop policy if exists "admins manage products" on public.products;
create policy "admins manage products" on public.products for all to authenticated using(public.is_store_admin()) with check(public.is_store_admin());
drop policy if exists "public reads store settings" on public.store_settings;
create policy "public reads store settings" on public.store_settings for select to anon,authenticated using(true);
drop policy if exists "admins update store settings" on public.store_settings;
create policy "admins update store settings" on public.store_settings for update to authenticated using(public.is_store_admin()) with check(public.is_store_admin());
drop policy if exists "public can submit orders" on public.orders;
create policy "public can submit orders" on public.orders for insert to anon,authenticated with check(status='pending' and payment_status='unverified');
drop policy if exists "admins manage orders" on public.orders;
create policy "admins manage orders" on public.orders for all to authenticated using(public.is_store_admin()) with check(public.is_store_admin());

grant select on public.categories,public.products,public.store_settings to anon,authenticated;
grant insert on public.orders to anon,authenticated;
grant select,insert,update,delete on public.categories,public.products to authenticated;
grant select,update on public.store_settings to authenticated;
grant select,update on public.orders to authenticated;
grant select on public.admins to authenticated;

-- Public product image bucket. Only store admins may upload, update or delete files.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('product-images','product-images',true,5242880,array['image/png','image/jpeg','image/webp'])
on conflict(id) do update set public=true,file_size_limit=5242880,allowed_mime_types=array['image/png','image/jpeg','image/webp'];
drop policy if exists "public can view product images" on storage.objects;
create policy "public can view product images" on storage.objects for select to anon,authenticated using(bucket_id='product-images');
drop policy if exists "admins upload product images" on storage.objects;
create policy "admins upload product images" on storage.objects for insert to authenticated with check(bucket_id='product-images' and public.is_store_admin());
drop policy if exists "admins update product images" on storage.objects;
create policy "admins update product images" on storage.objects for update to authenticated using(bucket_id='product-images' and public.is_store_admin()) with check(bucket_id='product-images' and public.is_store_admin());
drop policy if exists "admins delete product images" on storage.objects;
create policy "admins delete product images" on storage.objects for delete to authenticated using(bucket_id='product-images' and public.is_store_admin());
