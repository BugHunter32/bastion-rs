# Bastion-RS — Deployment & Usage Guide

This guide explains how to deploy **Bastion-RS** from a prebuilt GitHub Release binary onto any Ubuntu / Debian (`x86_64`) Linux server in under 2 minutes.

---

## 1. Download & Verify the Release (On the Server)

Download `bastion-v0.1.0-linux-x86_64.tar.gz` and `SHA256SUMS.txt` from the GitHub Releases page (or copy them via `scp` if the repo is private):

```bash
# Verify integrity before installing
sha256sum -c SHA256SUMS.txt

# Extract the release archive
mkdir -p /tmp/bastion-release
tar -xzf bastion-v0.1.0-linux-x86_64.tar.gz -C /tmp/bastion-release
```

---

## 2. Install Binary & Hardening Rules

```bash
sudo mkdir -p /opt/bastion /var/backups/bastion
sudo mv /tmp/bastion-release/bastion /usr/local/bin/bastion
sudo chmod 755 /usr/local/bin/bastion
sudo rm -rf /opt/bastion/rules
sudo mv /tmp/bastion-release/rules /opt/bastion/rules
```

Verify the installation:
```bash
bastion --version
```

---

## 3. Install the 24/7 Web Console Service (`systemd`)

Bind Bastion UI to `127.0.0.1:9443` (localhost-only for security) and run it permanently in the background:

```bash
sudo /usr/local/bin/bastion --rules-dir /opt/bastion/rules install-service \
  --bind 127.0.0.1 \
  --port 9443
```

Check service status and view your persistent access token:
```bash
sudo systemctl status bastion-ui --no-pager
sudo cat /etc/bastion/ui.token
```

*(By default, `/etc/bastion/allowed_users` is automatically created with `root` and your `sudo` user so unauthorized users cannot launch `bastion ui`.)*

---

## 4. Open the Web Console Securely (From Your Laptop)

Never expose the admin console port directly to the public internet. Tunnel it over SSH:

```bash
ssh -N -L 9443:127.0.0.1:9443 <user>@<server-ip>
```

Open **http://127.0.0.1:9443/** in your browser and paste the token from `/etc/bastion/ui.token`.

---

## 5. (Optional) Expose Public Release Drop Links Over HTTPS (Nginx)

To share `/drop/<token>` upload links with external developers while keeping the admin console 100% private on `127.0.0.1:9443`, add these two blocks inside your HTTPS `server { ... }` block in Nginx:

```nginx
location ^~ /drop/ {
    proxy_pass http://127.0.0.1:9443;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}

location ^~ /api/drop/ {
    client_max_body_size 512M;
    proxy_pass http://127.0.0.1:9443;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Reload Nginx:
```bash
sudo nginx -t && sudo systemctl reload nginx
```

---

## 6. CLI Usage Reference

```bash
# Read-only security audit
sudo bastion --rules-dir /opt/bastion/rules audit

# Preview hardening changes without touching any files
bastion --rules-dir /opt/bastion/rules apply --dry-run

# Apply a single rule or all failing rules (creates timestamped backups first)
sudo bastion --rules-dir /opt/bastion/rules apply --rule NET-001
sudo bastion --rules-dir /opt/bastion/rules apply

# List and roll back previous configuration backups
sudo bastion rollback --list
sudo bastion rollback --latest
sudo bastion rollback --id <BACKUP_ID>
```

> **Safety Tip:** Before applying `SSH-001` (Disable Root Login) or `SSH-002` (Disable Password Auth), verify you can log in with a non-root `sudo` user via SSH key in a separate terminal.

---

## 7. Upgrading to a Newer Release

```bash
sudo systemctl stop bastion-ui
sudo mv /path/to/new/bastion /usr/local/bin/bastion
sudo chmod 755 /usr/local/bin/bastion
sudo systemctl start bastion-ui
```
