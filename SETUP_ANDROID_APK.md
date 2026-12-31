# PSH Diet — Signed Android APK & GitHub Auto-Update Setup

This package builds a **signed Android APK** for PSH Diet using **GitHub Actions** (zero Render build/hosting cost) and checks **`version.json` on GitHub** for in-app update popups.

Because every APK is signed with the same persistent release keystore and keeps `applicationId = "com.prkshfitness.pshdiet"`, users **never need to uninstall** their current APK when updating to a new version.

---

## Step 1: Unzip into your GitHub repository
Extract the contents of `psh-diet-android-apk.zip` into the **root** of your PSH Diet GitHub repo so you have:
- `version.json`
- `.github/workflows/build-android-apk.yml`
- `android-app/...`

---

## Step 2: Generate your permanent Android signing key (run once)
Run this on your computer (requires Java `keytool`). **Back up `psh-release-key.jks` safely and NEVER commit it to GitHub.**

```bash
keytool -genkeypair -v \
  -keystore psh-release-key.jks \
  -keyalg RSA \
  -keysize 2048 \
  -validity 10000 \
  -alias pshdiet
```

Convert the `.jks` file to Base64 so you can store it in GitHub Secrets:
- **macOS / Linux:** `base64 -w 0 psh-release-key.jks` (or `base64 -i psh-release-key.jks | tr -d '\n'`)
- **Windows PowerShell:** `[Convert]::ToBase64String([IO.File]::ReadAllBytes("psh-release-key.jks")) | Set-Clipboard`

---

## Step 3: Add 4 secrets in GitHub
In your GitHub repo, go to **Settings → Secrets and variables → Actions → New repository secret** and add:

| Secret Name | Value |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | Base64 output from Step 2 |
| `ANDROID_KEYSTORE_PASSWORD` | Keystore password you chose in Step 2 |
| `ANDROID_KEY_ALIAS` | `pshdiet` |
| `ANDROID_KEY_PASSWORD` | Key password you chose in Step 2 |

---

## Step 4: Push to GitHub to build your first signed APK
Push to `main` (or go to **Actions → Build Signed PSH Diet Android APK → Run workflow**).

GitHub Actions will automatically:
1. Embed your exact GitHub `version.json` URL into the APK.
2. Compile and sign `PSH-Diet.apk` with your permanent key.
3. Publish it under **Releases → Latest**, giving you a permanent download link:
   ```
   https://github.com/parkash70841-hue/Diet-counter/releases/latest/download/PSH-Diet.apk
   ```

---

## Step 5: How to push future updates (in-app popup, no uninstall!)
Whenever you release an update:
1. Edit **`version.json`** in your GitHub repo and increase `latestVersionCode` by 1 (for example `1` → `2`) and bump `latestVersionName` (e.g. `"1.0.1"`):
   ```json
   {
     "latestVersionCode": 2,
     "latestVersionName": "1.0.1",
     "updateMessage": "A new version of PSH Diet is available! Please update the app — visit diet-counter.onrender.com",
     "updateUrl": "https://diet-counter.onrender.com",
     "forceUpdate": false
   }
   ```
2. Commit and push to `main`.
3. **What happens automatically:**
   - GitHub Actions builds and publishes the new signed `PSH-Diet.apk` (`versionCode = 2`).
   - Everyone who already installed `v1.0.0` immediately gets the **Update Available** popup inside their app telling them to visit `diet-counter.onrender.com` (with an **Update Now** button).
   - When they install the new APK, Android upgrades it **in place** without deleting their existing app or local data.
