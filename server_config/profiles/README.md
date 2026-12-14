# Profil Konfigurasi Uji

Folder ini berisi contoh konfigurasi untuk pengujian Compliance Auditor. Profil non-compliant hanya untuk VM uji, bukan untuk produksi.

File pada folder ini dibuat otomatis oleh `generate-profiles.sh`:

```bash
./generate-profiles.sh
./generate-profiles.sh --verify
```

## Compliant

- `compliant/00-compliance.conf` → `PermitRootLogin no`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`.
- `compliant/sudoers.d-compliance-auditor` → aturan sudo sempit untuk `auditor`.
- Pastikan grup `sudo` hanya berisi `admin`.

## Non-compliant

| File | Rule yang gagal | Cara memicu |
|---|---|---|
| `noncompliant/ssh-001.conf` | `SSH-001` | Pasang sebagai `/etc/ssh/sshd_config.d/00-compliance.conf`, lalu `sshd -t && systemctl reload ssh` |
| `noncompliant/ssh-002.conf` | `SSH-002` | Sama seperti di atas |
| `noncompliant/sudo-001.sudoers` | `SUDO-001` | Salin ke `/etc/sudoers.d/99-test-developer`, `chmod 0440`, `visudo -cf`, lalu pastikan user `developer` ada |
| `noncompliant/open-8080.service` | `PORT-001` | Salin ke `/etc/systemd/system/open-8080.service`, `systemctl daemon-reload`, `systemctl start open-8080` |

## Rollback

```bash
sudo rm -f /etc/ssh/sshd_config.d/00-compliance.conf
sudo sshd -t && sudo systemctl reload ssh
sudo rm -f /etc/sudoers.d/99-test-developer
sudo systemctl disable --now open-8080
sudo rm -f /etc/systemd/system/open-8080.service
sudo systemctl daemon-reload
```

> Setelah rollback, jalankan audit ulang untuk memastikan status kembali PASS.
