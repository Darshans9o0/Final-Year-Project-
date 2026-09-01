# Publishing PhishCatcher to the Chrome Web Store

Everything that doesn't require your own account is already done: icons, manifest,
screenshots, listing copy, and a privacy policy. The steps below are the ones only
you can do — they need your identity, your payment method, and your Google account.

## What's already prepared

| Asset | Location |
| --- | --- |
| Extension package | `phishcatcher-frontend/public/phishcatcher-extension.zip` (rebuilds automatically via `npm run build:extension`) |
| Icons (16/32/48/128) | `extension/icons/` |
| Screenshots (1280×800) | `extension/store-assets/screenshot-1-safe.png`, `screenshot-2-phishing.png` |
| Listing copy (short + detailed description) | `extension/store-assets/listing-copy.md` |
| Privacy policy | https://claude.ai/code/artifact/dbe8e30e-c14e-47f3-8ff3-3f8400207f14 — **click Share on it before submitting**, it's private by default |

## Steps

1. **Create a Google Developer account for the Chrome Web Store**
   Go to https://chrome.google.com/webstore/devconsole, sign in with the Google
   account you want to own this extension, and pay the one-time **$5 USD**
   registration fee if you haven't registered as a Chrome Web Store developer
   before.

2. **Create a new item**
   In the dashboard, click **New Item** and upload
   `phishcatcher-frontend/public/phishcatcher-extension.zip`. If you've changed
   the extension since I last built it, run `npm run build:extension` in
   `phishcatcher-frontend/` first to regenerate it from the current source.

3. **Fill in the Store Listing tab** using `listing-copy.md`:
   - Short description → paste as-is
   - Detailed description → paste as-is
   - Category → Productivity or Tools (pick whichever the dropdown offers)
   - Language → English (United States)
   - Screenshots → upload both PNGs from `store-assets/`
   - Store icon → upload `extension/icons/icon128.png`

4. **Privacy practices tab**
   - Paste the privacy policy URL
   - Declare the permissions justification: `tabs`/`activeTab` is used to read
     the active tab's URL only when the user clicks "Analyze Website"; host
     permission for the API host is used to send that URL for analysis and
     receive the result. (Matches `store-assets/listing-copy.md` and the
     privacy policy text.)
   - You'll need to confirm a **support email** (used both here and in the
     privacy policy's contact section).

5. **Submit for review.** Google's review can take anywhere from a few hours to
   several days for a first-time submission.

6. **Once approved**, copy the listing's URL (looks like
   `https://chromewebstore.google.com/detail/<name>/<32-char-id>`) and give it
   to me — I'll change the "Add Extension" button to open that page directly
   (a real "View in Chrome Web Store" link), the closest thing to one-click
   install a browser allows: the actual "Add to Chrome" click still happens on
   Google's page, but it's one click away instead of a manual zip/unzip/Load
   unpacked flow.

## Note on updates

Every future change to `extension/` needs to be re-zipped
(`npm run build:extension`) and re-uploaded through the dashboard as a new
version — publishing isn't a one-time link to your live source, Google reviews
each version.
