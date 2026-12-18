# Turn on automatic security updates for Harvin (one-time, ~15 minutes, free)

Chrome stays safe because it gets new Chromium security fixes almost every week.
Harvin can do the same: GitHub (free) rebuilds Harvin every Wednesday on the newest
Chromium and publishes it. Every Harvin you install from there updates itself.

## 1. Create a GitHub account and an empty repository
1. Sign up at https://github.com (free).
2. Click **New repository** -> name it `harvin` -> choose **Public** (free unlimited
   build minutes; Private also works but uses your free-minutes allowance) -> **Create repository**.

## 2. Upload the Harvin project
1. On the new repository page click **uploading an existing file**.
2. Unzip `Harvin-Project-Source.zip` on your PC and drag **all of its contents**
   (the `src`, `ci`, `.github` folders and `package.json`, `package-lock.json` files) into the page.
   - Tip: the `.github` folder is hidden in Windows Explorer. Turn on View -> Show -> Hidden items.
   - If drag-and-drop skips `.github`, install GitHub Desktop (https://desktop.github.com),
     clone the repository, copy the files in, and press **Commit** then **Push**.
3. Click **Commit changes**.

## 3. Build your first release
1. Open the **Actions** tab of your repository (click "I understand... enable" if asked).
2. Choose **Build and release Harvin** -> **Run workflow** -> **Run workflow**.
3. After ~10 minutes a green tick appears. Open **Releases** (right side of the repo page).
4. Download `Harvin-Setup-2.x.0.exe` and install it.

From now on:
- Every Wednesday GitHub checks for a newer Chromium. If there is one it builds,
  **tests that Harvin starts**, and publishes a new release. If the test fails, nothing is published.
- Installed Harvin checks for updates every 4 hours, downloads in the background and shows
  **"Security update ready - Restart now"**. (Menu -> Check for updates to check manually.)
- If a build ever fails, GitHub emails you. That usually means a big Chromium/Electron change
  needs a small code fix.

## 4. (Recommended) Code-sign Harvin
Without a code-signing certificate Windows SmartScreen shows "Windows protected your PC"
and Windows cannot prove the installer came from you. Buy an OV/EV code-signing certificate
(or use Microsoft Azure Trusted Signing, a low-cost monthly option), then in the repo go to
**Settings -> Secrets and variables -> Actions** and add:
- `WIN_CSC_LINK` - the .pfx certificate file, base64-encoded
- `WIN_CSC_KEY_PASSWORD` - its password
The workflow signs automatically when these exist. Once signed, updates are also verified
against your signature before installing.

## 5. (Optional) Google Safe Browsing - the same phishing database Chrome uses
1. Go to https://console.cloud.google.com -> create a project -> **APIs & Services -> Library**
   -> search **Safe Browsing API** -> **Enable**.
2. **APIs & Services -> Credentials -> Create credentials -> API key**. Copy it.
3. In Harvin: Menu -> Privacy & security -> paste it into **Google Safe Browsing API key**.
