-- صلاحيات service_role من البداية حتى لا يرجع الوسيط فارغًا بصمت
grant select, insert, update, delete on public.amanat_accounts to service_role;
grant select, insert, update, delete on public.amanat_churches to service_role;
grant select, insert, update, delete on public.amanat_church_data to service_role;
grant select, insert, update, delete on public.amanat_sessions to service_role;
grant select, insert, update, delete on public.amanat_app_version to service_role;
grant select, insert, update, delete on public.amanat_setup_tokens to service_role;
