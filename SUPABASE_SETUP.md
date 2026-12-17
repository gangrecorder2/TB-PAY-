# Supabase setup

The app uses Supabase Auth for sign-in and Supabase Postgres with row-level security for shared data. The browser only contains the project URL and publishable key; never put a Supabase secret/service-role key in the app.

1. In the Supabase project, open **SQL Editor**, create a query, paste the contents of `supabase-schema.sql`, and run it.
2. In **Authentication → Providers**, enable **Email** sign-in. For users created manually in the dashboard, turn off email confirmation or use the dashboard's auto-confirm option.
3. In **Authentication → Users**, create the administrator using their email and password. Copy the user's UID.
4. In **SQL Editor**, add the administrator profile (replace the UID):

   ```sql
   insert into public.tbpay_profiles (user_id, role)
   values ('AUTH_USER_UID', 'admin')
   on conflict (user_id) do update set role = 'admin', merchant_id = null;
   ```

5. Sign in to TB PAY with the admin email/password and captcha. If this browser already has local app data and the Supabase data tables are empty, the app offers to import that local data.
6. To provision a merchant, create its business profile in the admin panel, create its Supabase Auth user with email `<merchantId>@tbpay.local` and a password, then add its profile:

   ```sql
   insert into public.tbpay_profiles (user_id, role, merchant_id)
   values ('MERCHANT_AUTH_UID', 'merchant', 'MERCHANT_ID')
   on conflict (user_id) do update set role = 'merchant', merchant_id = excluded.merchant_id;
   ```

   The merchant signs in with the merchant ID and that Auth password.

Existing Firestore data is not copied automatically. The local browser import does not migrate data stored in another cloud project. Keep the Firebase project intact until any needed data has been exported and safely migrated.
