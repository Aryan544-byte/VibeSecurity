# Run the experimental model on your PC, for the live website (free)

This lets your website's model hints come from the model running on this computer,
through a secure tunnel, instead of running on your paid server. **Your PC must be
on, awake and connected to the internet** for hints to work; if it is off, scans
still run normally, just without the model hints.

You need 4 things open or done, in this order, every time:

1. The model service running on this PC (`model_service.bat`)
2. A tunnel open (`start_tunnel.bat`)
3. Two settings on your website's server pointing at that tunnel
4. (First time only) `cloudflared` installed, and a password created

## Step 1: install `cloudflared` (one time only)

This is Cloudflare's free tunnel program. In PowerShell:

```powershell
winget install --id Cloudflare.cloudflared
```

If `winget` is not available, download the Windows installer from
[github.com/cloudflare/cloudflared/releases](https://github.com/cloudflare/cloudflared/releases)
(the file named `cloudflared-windows-amd64.msi`) and run it.

Close and reopen PowerShell afterwards, then check it worked:

```powershell
cloudflared --version
```

## Step 2: create a password (one time only)

This is the shared secret between your PC and your website. Nobody else must see it.
Generate one in PowerShell and keep the window open, you will need to copy it twice:

```powershell
-join ((48..57)+(97..122)|Get-Random -Count 40|%{[char]$_})
```

Copy the random text it prints. That is your `MODEL_SERVICE_TOKEN`.

## Step 3: every time you want hints live, in order

**Window A** — start the model:

```powershell
$env:MODEL_SERVICE_TOKEN = "paste-the-password-from-step-2"
D:\Scanner\VibeSecurity\ai\training\model_service.bat
```

Wait for `Starting the model service on http://127.0.0.1:8800`, then leave this
window open.

**Window B** — start the tunnel:

```powershell
D:\Scanner\VibeSecurity\ai\training\start_tunnel.bat
```

Wait for a line containing a web address like
`https://two-three-random-words.trycloudflare.com`. Copy that whole address.
Leave this window open too. **The address changes every time you run this**, so
you will need to update Step 4 again if you restart it.

## Step 4: tell your website's server (one time, update only if the address changes)

On your hosting provider's dashboard (for example Render), open your backend
service's Environment settings and set:

| Name | Value |
|---|---|
| `MODEL_SERVICE_URL` | The `https://....trycloudflare.com` address from Window B |
| `MODEL_SERVICE_TOKEN` | The same password from Step 2 |

Save, and let it redeploy or restart. This does not need the model files or
PyTorch on the server; the server now asks your PC instead.

## Checking it works

From any computer, in a browser or PowerShell:

```powershell
curl https://your-address.trycloudflare.com/health
```

You should see `{"status":"ok","model_loaded":true}`. Then run a code scan on
your website with code that looks like a classic SQL injection, and look for a
finding starting with `[Experimental model]`.

## Stopping

Close Window A and Window B (or press `Ctrl+C` in each). Your website keeps
working; it just stops showing model hints until you start them again.

## A free alternative to a Quick Tunnel

The address above changes every restart, which is fine to try this out, but
annoying day to day. Cloudflare's own documentation says Quick Tunnels are "for
testing and development" and recommends a **named tunnel** for a stable address,
which needs your domain's DNS to be managed by Cloudflare (free to set up, but a
bigger step). We have not set that up; ask if you want to.

## If it does not work

| Problem | Likely cause |
|---|---|
| Window A shows "MODEL_SERVICE_TOKEN is not set" | Set `$env:MODEL_SERVICE_TOKEN` in that same window before running the script |
| Window B: "cloudflared is not installed" | Repeat Step 1, then reopen PowerShell |
| The website's scans show no model hints, no error | Window A or B is closed, or your PC went to sleep |
| `/health` from outside shows nothing | The tunnel address in `MODEL_SERVICE_URL` is stale; copy the current one from Window B |
| Your PC's sleep settings turn the screen or network off | In Windows Settings → System → Power, turn off sleep while plugged in |
