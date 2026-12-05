-- 3D SPACE: схема бази даних Supabase. Виконайте цілком в SQL Editor.
create table profiles(
  id uuid primary key references auth.users on delete cascade,
  login text unique not null, full_name text not null default '',
  role text not null default 'student' check (role in ('admin','student')),
  status text not null default 'active' check (status in ('pending','active','paused','blocked')),
  last_seen timestamptz, created_at timestamptz default now());
create table courses(
  id uuid primary key default gen_random_uuid(), n int not null, title text not null,
  description text default '', cover_path text, is_open boolean default false, archived boolean default false);
create table groups(
  id uuid primary key default gen_random_uuid(), course_id uuid not null references courses on delete cascade,
  name text not null, start_date date, telegram_url text, zoom_url text, archived boolean default false);
create table enrollments(
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references profiles on delete cascade,
  group_id uuid not null references groups on delete cascade,
  course_id uuid not null references courses on delete cascade,
  created_at timestamptz default now(), unique(student_id, group_id));
create table lessons(
  id uuid primary key default gen_random_uuid(), course_id uuid not null references courses on delete cascade,
  n int not null default 1, title text not null, description text default '', goal text default '', tools text default '',
  materials text default '', video_short text, video_short_path text, video_main text, video_main_path text,
  task text default '', extra text default '', refs text[] default '{}', open_all boolean default false);
create table lesson_access(
  lesson_id uuid not null references lessons on delete cascade,
  group_id uuid references groups on delete cascade, student_id uuid references profiles on delete cascade,
  check ((group_id is null) <> (student_id is null)));
create table schedule(
  id uuid primary key default gen_random_uuid(), title text not null, description text default '',
  starts_at timestamptz not null, zoom_url text, cancelled boolean default false);
create table schedule_groups(
  schedule_id uuid references schedule on delete cascade, group_id uuid references groups on delete cascade,
  primary key(schedule_id, group_id));
create table resources(
  id uuid primary key default gen_random_uuid(), title text not null, description text default '',
  category text not null, subcategory text, preview_path text, file_path text not null, file_name text,
  format text, size_bytes bigint, lesson_id uuid references lessons on delete set null,
  course_id uuid references courses on delete cascade, created_at timestamptz default now());
create table resource_groups(
  resource_id uuid references resources on delete cascade, group_id uuid references groups on delete cascade,
  primary key(resource_id, group_id));
create table progress(
  student_id uuid references profiles on delete cascade, lesson_id uuid references lessons on delete cascade,
  completed_at timestamptz default now(), primary key(student_id, lesson_id));

-- ---------- допоміжні функції (виконуються на сервері) ----------
create function is_admin() returns boolean language sql security definer stable set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and role='admin' and status='active') $$;
create function is_active() returns boolean language sql security definer stable set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and status='active') $$;
create function my_group(g uuid) returns boolean language sql security definer stable set search_path=public as
$$ select is_active() and exists(select 1 from enrollments where student_id=auth.uid() and group_id=g) $$;
create function my_course(c uuid) returns boolean language sql security definer stable set search_path=public as
$$ select is_active() and exists(select 1 from enrollments where student_id=auth.uid() and course_id=c) $$;
create function can_see_lesson(l uuid) returns boolean language sql security definer stable set search_path=public as
$$ select is_admin() or exists(
  select 1 from lessons le join courses c on c.id=le.course_id
  join enrollments e on e.course_id=le.course_id and e.student_id=auth.uid()
  where le.id=l and is_active() and c.is_open and (le.open_all or exists(
    select 1 from lesson_access a where a.lesson_id=le.id and (a.student_id=auth.uid() or a.group_id=e.group_id)))) $$;
create function can_see_resource(r uuid) returns boolean language sql security definer stable set search_path=public as
$$ select is_admin() or exists(
  select 1 from resources x join enrollments e on e.student_id=auth.uid() and (x.course_id is null or x.course_id=e.course_id)
  where x.id=r and is_active() and (
    not exists(select 1 from resource_groups g where g.resource_id=x.id)
    or exists(select 1 from resource_groups g where g.resource_id=x.id and g.group_id=e.group_id))) $$;
create function my_totals() returns table(course_id uuid, total bigint) language sql security definer stable set search_path=public as
$$ select l.course_id, count(*) from lessons l where my_course(l.course_id) group by l.course_id $$;
create function touch() returns void language sql security definer set search_path=public as
$$ update profiles set last_seen=now() where id=auth.uid() $$;

-- ---------- права доступу (RLS) ----------
do $$ declare t text; begin
  foreach t in array array['profiles','courses','groups','enrollments','lessons','lesson_access','schedule','schedule_groups','resources','resource_groups','progress']
  loop
    execute format('alter table %I enable row level security', t);
    execute format('create policy admin_all on %I for all using (is_admin()) with check (is_admin())', t);
  end loop; end $$;
create policy s_profiles on profiles for select using (id=auth.uid());
create policy s_courses on courses for select using (is_open and my_course(id));
create policy s_groups on groups for select using (my_group(id));
create policy s_enr on enrollments for select using (student_id=auth.uid());
create policy s_lessons on lessons for select using (can_see_lesson(id));
create policy s_sched on schedule for select using (exists(select 1 from schedule_groups sg where sg.schedule_id=id and my_group(sg.group_id)));
create policy s_sg on schedule_groups for select using (my_group(group_id));
create policy s_res on resources for select using (can_see_resource(id));
create policy s_prog on progress for select using (student_id=auth.uid());
create policy s_prog_ins on progress for insert with check (student_id=auth.uid() and is_active() and can_see_lesson(lesson_id));

-- ---------- сховище файлів (приватне) ----------
insert into storage.buckets(id,name,public) values('files','files',false) on conflict do nothing;
create policy f_admin on storage.objects for all using (bucket_id='files' and is_admin()) with check (bucket_id='files' and is_admin());
create policy f_student on storage.objects for select using (bucket_id='files' and (
  exists(select 1 from courses c where c.cover_path=name) or
  exists(select 1 from resources r where (r.file_path=name or r.preview_path=name) and can_see_resource(r.id)) or
  exists(select 1 from lessons l where can_see_lesson(l.id) and (name=any(l.refs) or name in (l.video_short_path,l.video_main_path)))));

-- ---------- 10 порожніх курсів ----------
insert into courses(n,title) select g,'Курс '||g from generate_series(1,10) g;

-- ---------- самореєстрація: новий акаунт отримує профіль зі статусом "pending" ----------
create function handle_new_user() returns trigger language plpgsql security definer set search_path=public as $$
begin
  insert into profiles(id, login, full_name, role, status)
  values (new.id, split_part(new.email,'@',1), coalesce(new.raw_user_meta_data->>'full_name',''), 'student', 'pending')
  on conflict do nothing;
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function handle_new_user();
