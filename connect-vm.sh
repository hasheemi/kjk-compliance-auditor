#!/bin/bash

# Script koneksi SSH ke VM CloudRaya - Tugas Network Security
# Kelompok 3

KEY_PATH="$HOME/.ssh/ssh-key-fp-kjk-kelompok-3"
VM_IP="199.180.128.49"
VM_USER="root"

# Pastikan permission key benar (400 = hanya pemilik yang bisa baca)
chmod 400 "$KEY_PATH"

# Koneksi SSH
ssh -i "$KEY_PATH" "$VM_USER@$VM_IP"
