# Firebase setup

1. In Firebase Console, create a project, enable **Authentication → Email/Password**, create a Cloud Firestore database, and register a web app.
2. Copy the web app configuration into the commented `firebaseConfig` block near the start of the main script in `tb-pay,index.html`. The web config is public; do not paste service-account keys or gateway API secrets there.
3. Publish the rules from `firestore.rules` in **Firestore Database → Rules** before using the app.
4. Create each user in **Authentication → Users**. Create a Firestore document at `users/{uid}` (using that user's Authentication UID) with `role: "admin"` for the administrator, or `role: "merchant"` and the merchant's `merchantId` for a merchant. These profile documents are provisioned in the console; client writes to them are denied.
5. Sign in using the Firebase Auth email and password for an admin. For merchants, enter the `merchantId` in the Login ID field and the Firebase Auth password. Merchant accounts should use the synthetic Auth email `<merchantId>@tbpay.local` (for example, `MCH123@tbpay.local`). Create merchant business profiles from the admin panel. Each merchant must also have an Auth user and matching `users/{uid}` profile before sign-in.

On the first administrator sign-in, if Firestore is empty and this browser has existing local data, the app asks whether to import it. Credentials and gateway keys are excluded from the import. Other browsers' localStorage cannot be migrated automatically.

`merchants` documents contain balances and saved bank accounts, but never passwords or payment passwords. `admin_config/gateway` is restricted to `merchantId`, `displayName`, and `endpoint`; an API key must stay in a trusted server-side secret store. A static GitHub Pages app cannot safely protect gateway API secrets.
