import tkinter as tk
from tkinter import filedialog, messagebox
import hashlib
import requests
import os
import time
import threading

# =========================
# VirusTotal API Ayarları
# =========================
API_KEY = "BURAYA_VIRUSTOTAL_API_KEY_YAZ"
BASE_URL = "https://www.virustotal.com/api/v3"

dosya_konum = ""


# =========================
# Hash Hesaplama
# =========================
def sha256_hesapla(dosya_yolu):
    sha256 = hashlib.sha256()
    with open(dosya_yolu, "rb") as f:
        for parca in iter(lambda: f.read(8192), b""):
            sha256.update(parca)
    return sha256.hexdigest()


# =========================
# VirusTotal İstekleri
# =========================
def vt_headers():
    return {"x-apikey": API_KEY}


def dosya_hash_ile_sorgula(sha256_hash):
    url = f"{BASE_URL}/files/{sha256_hash}"
    response = requests.get(url, headers=vt_headers(), timeout=30)

    if response.status_code == 200:
        return response.json()
    elif response.status_code == 404:
        return None
    else:
        raise Exception(f"Hash sorgulama hatası: {response.text}")


def dosya_yukle(dosya_yolu):
    url = f"{BASE_URL}/files"

    with open(dosya_yolu, "rb") as f:
        files = {"file": (os.path.basename(dosya_yolu), f)}
        response = requests.post(url, headers=vt_headers(), files=files, timeout=120)

    if response.status_code in (200, 201):
        return response.json()
    else:
        raise Exception(f"Dosya yükleme hatası: {response.text}")


def analiz_sonuclari_getir(analysis_id):
    url = f"{BASE_URL}/analyses/{analysis_id}"
    response = requests.get(url, headers=vt_headers(), timeout=30)

    if response.status_code == 200:
        return response.json()
    else:
        raise Exception(f"Analiz hatası: {response.text}")


# =========================
# RAPOR
# =========================
def rapor_metni_olustur(vt_json, dosya_yolu, sha256_hash):
    try:
        attrs = vt_json["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
    except:
        return "Rapor alınamadı (API response hatası)"

    return f"""
Dosya: {dosya_yolu}
SHA-256: {sha256_hash}

VirusTotal Sonucu:
- Zararlı: {stats.get('malicious', 0)}
- Şüpheli: {stats.get('suspicious', 0)}
- Temiz: {stats.get('harmless', 0)}
- Tespit edilemedi: {stats.get('undetected', 0)}
"""


# =========================
# THREAD SAFE SCAN
# =========================
def scan_worker():
    try:
        sonuc_metini.delete("1.0", tk.END)
        sonuc_metini.insert(tk.END, "Dosya analiz ediliyor...\n")

        sha256_hash = sha256_hesapla(dosya_konum)

        vt_kaydi = dosya_hash_ile_sorgula(sha256_hash)

        if vt_kaydi:
            rapor = rapor_metni_olustur(vt_kaydi, dosya_konum, sha256_hash)
            sonuc_metini.delete("1.0", tk.END)
            sonuc_metini.insert(tk.END, rapor)
            return

        sonuc_metini.insert(tk.END, "Dosya yükleniyor...\n")

        yukleme_sonucu = dosya_yukle(dosya_konum)
        analysis_id = yukleme_sonucu["data"]["id"]

        sonuc_metini.insert(tk.END, "Analiz bekleniyor...\n")

        for _ in range(12):
            time.sleep(5)
            analiz = analiz_sonuclari_getir(analysis_id)

            durum = analiz.get("data", {}).get("attributes", {}).get("status", "")

            if durum == "completed":
                break

        vt_kaydi = dosya_hash_ile_sorgula(sha256_hash)

        if vt_kaydi:
            rapor = rapor_metni_olustur(vt_kaydi, dosya_konum, sha256_hash)
            sonuc_metini.delete("1.0", tk.END)
            sonuc_metini.insert(tk.END, rapor)

    except Exception as e:
        sonuc_metini.delete("1.0", tk.END)
        sonuc_metini.insert(tk.END, f"Hata oluştu:\n{str(e)}")


# =========================
# UI ACTIONS
# =========================
def dosya_sec():
    global dosya_konum
    secilen = filedialog.askopenfilename()

    if secilen:
        dosya_konum = secilen
        secili_dizin.config(text="Seçili dosya: " + dosya_konum)


def dosya_kontrol_et():
    if not dosya_konum:
        messagebox.showwarning("Uyarı", "Önce dosya seçin.")
        return

    # THREAD START
    thread = threading.Thread(target=scan_worker)
    thread.daemon = True
    thread.start()


# =========================
# ARAYÜZ
# =========================
root = tk.Tk()
root.title("VirusTotal Dosya Kontrol Aracı")
root.geometry("900x700")
root.resizable(False, False)

tk.Label(root, text="VirusTotal ile Dosya Kontrol", font=("Helvetica", 18, "bold")).pack(pady=15)

tk.Button(root, text="Dosya Seç", command=dosya_sec, width=20, height=2).pack(pady=10)

secili_dizin = tk.Label(root, text="Seçili dosya yok", font=("Helvetica", 11), wraplength=800)
secili_dizin.pack(pady=10)

tk.Button(root, text="Kontrol Et", command=dosya_kontrol_et, width=20, height=2).pack(pady=10)

sonuc_metini = tk.Text(root, width=100, height=25, wrap="word", font=("Helvetica", 11))
sonuc_metini.pack(pady=20)

root.mainloop()