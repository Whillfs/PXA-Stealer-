import os
import hashlib
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
import requests
import datetime
import webbrowser

# VirusTotal API Key (substitua pela sua)
VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"

SUSPICIOUS_EXTENSIONS = ['.exe', '.dll', '.scr', '.pif', '.bat', '.cmd', '.js', '.vbs']
KNOWN_PXA_HASHES = [
    "d41d8cd98f00b204e9800998ecf8427e",
    # Adicione mais hashes conhecidos aqui
]

def file_hash(filepath):
    """Calcula o hash SHA256 de um arquivo"""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception as e:
        return None

def scan_folder(folder, days=0, min_size_mb=0):
    """Escaneia a pasta, filtrando por data e tamanho mínimo"""
    results = []
    now = datetime.datetime.now()
    for root, dirs, files in os.walk(folder):
        for file in files:
            filepath = os.path.join(root, file)
            _, ext = os.path.splitext(file)
            # Filtrar pela data de modificação
            if days > 0:
                mtime = os.path.getmtime(filepath)
                mod_date = datetime.datetime.fromtimestamp(mtime)
                if (now - mod_date).days > days:
                    continue
            # Filtrar por tamanho
            if min_size_mb > 0:
                size_mb = os.path.getsize(filepath)/(1024*1024)
                if size_mb < min_size_mb:
                    continue
            if ext.lower() in SUSPICIOUS_EXTENSIONS:
                hash_ = file_hash(filepath)
                size_mb = os.path.getsize(filepath)/(1024*1024)
                if hash_:
                    if hash_ in KNOWN_PXA_HASHES:
                        status = "Variante conhecida do PXA Stealer!"
                    else:
                        status = "Arquivo suspeito - verificar manualmente."
                    results.append((filepath, hash_, status, size_mb))
    return results

def vt_upload(filepath):
    """Envia arquivo para VirusTotal e retorna ID do scan"""
    url = "https://www.virustotal.com/api/v3/files"
    try:
        with open(filepath, "rb") as f:
            files = {"file": (os.path.basename(filepath), f)}
            headers = {"x-apikey": VT_API_KEY}
            response = requests.post(url, files=files, headers=headers)
            if response.status_code == 200:
                vt_id = response.json().get("data", {}).get("id", "")
                vt_url = f"https://www.virustotal.com/gui/file/{vt_id}/detection"
                return vt_id, vt_url
            else:
                return None, f"Erro ao enviar: {response.text}"
    except Exception as e:
        return None, f"Erro: {str(e)}"

def vt_report(file_hash):
    """Consulta relatório do VirusTotal usando hash SHA256"""
    if not VT_API_KEY or VT_API_KEY == "YOUR_VIRUSTOTAL_API_KEY":
        return "Configure sua chave de API do VirusTotal!"
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            data = response.json()["data"]["attributes"]
            stats = data.get("last_analysis_stats", {})
            malware_names = []
            for engine, result in data.get("last_analysis_results", {}).items():
                if result.get("category") == "malicious":
                    malware_names.append(result.get("result"))
            vt_url = f"https://www.virustotal.com/gui/file/{file_hash}/detection"
            summary = (
                f"VirusTotal: {stats.get('malicious', 0)} motores detectaram como malicioso.\n"
                f"Possíveis nomes: {', '.join(set(malware_names)) if malware_names else 'Não identificado'}\n"
                f"Link: {vt_url}"
            )
            return summary
        else:
            return f"Erro ao consultar: {response.text}"
    except Exception as e:
        return f"Erro: {str(e)}"

class StealerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Detector de PXA Stealer - Avançado")
        self.folder_path = tk.StringVar()
        self.results = []
        self.days = tk.IntVar(value=0)
        self.min_size_mb = tk.DoubleVar(value=0)
        self.selected_files = []
        self.vt_links = {}

        frm = tk.Frame(root)
        frm.pack()
        tk.Label(frm, text="Pasta para escanear:").pack(side=tk.LEFT)
        tk.Entry(frm, textvariable=self.folder_path, width=40).pack(side=tk.LEFT)
        tk.Button(frm, text="Selecionar Pasta", command=self.select_folder).pack(side=tk.LEFT)
        tk.Label(frm, text="Últimos X dias:").pack(side=tk.LEFT)
        tk.Entry(frm, textvariable=self.days, width=5).pack(side=tk.LEFT)
        tk.Label(frm, text="Tamanho min. (MB):").pack(side=tk.LEFT)
        tk.Entry(frm, textvariable=self.min_size_mb, width=5).pack(side=tk.LEFT)
        tk.Button(frm, text="Escanear", command=self.run_scan).pack(side=tk.LEFT)
        tk.Button(frm, text="Limpar", command=self.clear_results).pack(side=tk.LEFT)

        frm2 = tk.Frame(root)
        frm2.pack()
        tk.Button(frm2, text="Enviar ao VirusTotal", command=self.send_vt).pack(side=tk.LEFT)
        tk.Button(frm2, text="Consultar VirusTotal", command=self.consult_vt).pack(side=tk.LEFT)

        self.text = scrolledtext.ScrolledText(root, width=120, height=30)
        self.text.pack(fill=tk.BOTH, expand=True)
        self.text.bind("<Button-1>", self.open_vt_link)

    def select_folder(self):
        path = filedialog.askdirectory()
        if path:
            self.folder_path.set(path)

    def run_scan(self):
        folder = self.folder_path.get()
        if not folder or not os.path.isdir(folder):
            messagebox.showerror("Erro", "Selecione uma pasta válida!")
            return
        days = self.days.get()
        min_size = self.min_size_mb.get()
        self.results = scan_folder(folder, days=days, min_size_mb=min_size)
        self.text.delete("1.0", tk.END)
        self.selected_files.clear()
        self.vt_links.clear()
        if not self.results:
            self.text.insert(tk.END, "Nenhum arquivo suspeito encontrado.\n")
            return
        for i, (filepath, hash_, status, size_mb) in enumerate(self.results):
            line = (
                f"[{i+1}] {filepath}\n"
                f"Hash: {hash_}\n"
                f"Tamanho: {size_mb:.2f} MB\n"
                f"Status: {status}\n"
                f"VirusTotal: Clique aqui para consultar\n\n"
            )
            self.text.insert(tk.END, line)
            self.selected_files.append((filepath, hash_))
            self.vt_links[self.text.index(f"{i*6+5}.0")] = hash_  # index para clique

    def send_vt(self):
        if not VT_API_KEY or VT_API_KEY == "YOUR_VIRUSTOTAL_API_KEY":
            messagebox.showerror("Erro", "Configure sua chave de API do VirusTotal!")
            return
        if not self.selected_files:
            messagebox.showinfo("Info", "Nenhum arquivo para enviar.")
            return
        for filepath, hash_ in self.selected_files:
            vt_id, vt_url = vt_upload(filepath)
            if vt_id:
                self.text.insert(tk.END, f"Arquivo enviado ao VirusTotal! Link: {vt_url}\n\n")
            else:
                self.text.insert(tk.END, f"Falha ao enviar {filepath}: {vt_url}\n\n")

    def consult_vt(self):
        if not self.selected_files:
            messagebox.showinfo("Info", "Nenhum arquivo para consultar.")
            return
        for _, hash_ in self.selected_files:
            result = vt_report(hash_)
            self.text.insert(tk.END, f"{result}\n\n")

    def open_vt_link(self, event):
        # Detecta clique na linha e abre VirusTotal para o hash
        index = self.text.index(f"@{event.x},{event.y}")
        # Procura índice mais próximo para o hash
        closest = min(self.vt_links.keys(), key=lambda k: abs(self.text.compare(index, ">", k)))
        hash_ = self.vt_links.get(closest)
        if hash_:
            vt_url = f"https://www.virustotal.com/gui/file/{hash_}/detection"
            webbrowser.open(vt_url)

    def clear_results(self):
        self.text.delete("1.0", tk.END)
        self.selected_files.clear()
        self.vt_links.clear()

if __name__ == "__main__":
    root = tk.Tk()
    app = StealerGUI(root)
    root.mainloop()