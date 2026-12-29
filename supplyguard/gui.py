"""VibeSecOps-style SupplyGuard interface."""
import json,tkinter as tk
from tkinter import filedialog,messagebox,scrolledtext
from .model import Policy,report,sbom
from .npm import scan_npm
from .piplock import scan_pip
BG="#111827";PANEL="#1f2937";ACCENT="#22d3c5";TEXT="#f8fafc";MUTED="#9ca3af"
def main():
 root=tk.Tk();root.title("SupplyGuard | Security review");root.geometry("900x620");root.configure(bg=BG)
 tk.Label(root,text="SupplyGuard",font=("Segoe UI",22,"bold"),fg=TEXT,bg=BG).pack(anchor="w",padx=24,pady=(22,2))
 tk.Label(root,text="Offline dependency and SBOM review",font=("Segoe UI",11),fg=MUTED,bg=BG).pack(anchor="w",padx=25)
 form=tk.Frame(root,bg=BG);form.pack(fill="x",padx=24,pady=18);eco=tk.StringVar(value="npm");path=tk.StringVar()
 tk.OptionMenu(form,eco,"npm","pip").pack(side="left",padx=(0,10))
 tk.Entry(form,textvariable=path,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat").pack(side="left",fill="x",expand=True,ipady=9)
 def choose():
  value=filedialog.askopenfilename(filetypes=[("Lock files","*.json *.txt"),("All files","*.*")])
  if value:path.set(value)
 tk.Button(form,text="Choose lockfile",command=choose,bg=ACCENT,fg="#062b2b",relief="flat").pack(side="left",padx=(10,0),ipady=7)
 out=scrolledtext.ScrolledText(root,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat",font=("Consolas",10));out.pack(fill="both",expand=True,padx=24,pady=(0,24))
 def run():
  try:
   if eco.get()=="npm": components,findings=scan_npm(json.loads(open(path.get(),encoding="utf-8").read()),Policy())
   else: components,findings=scan_pip(open(path.get(),encoding="utf-8").read(),Policy())
   out.delete("1.0","end");out.insert("end",json.dumps({"report":report(components,findings),"sbom":sbom(components)},indent=2))
  except Exception as exc:messagebox.showerror("Review failed",str(exc))
 tk.Button(root,text="Review dependencies",command=run,bg=ACCENT,fg="#062b2b",relief="flat",font=("Segoe UI",11,"bold")).pack(pady=(0,18),ipadx=14,ipady=8)
 root.mainloop()
if __name__=="__main__":main()
