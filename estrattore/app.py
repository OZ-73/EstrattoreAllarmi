"""Estrattore Allarmi - interfaccia Windows (tkinter)."""
import datetime
import getpass
import importlib
import os
import queue
import sys
import threading
import time
import traceback
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    from . import report, zap21_alarms
except ImportError:          # avvio diretto (python app.py)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import report
    import zap21_alarms

VERSIONE = '1.0'
TITOLO = 'Estrattore Allarmi TIA Portal'


def esegui_estrazione(path):
    """estrazione in uno stato pulito del motore (variabili globali azzerate a ogni progetto)"""
    eng = importlib.reload(zap21_alarms)
    eng.PLACEHOLDER_MODE = 'doc'
    return eng.extract(path)


class Tabella(ttk.Frame):
    """Treeview con barre di scorrimento e ordinamento per colonna"""

    def __init__(self, master, colonne, larghezze, **kw):
        super().__init__(master)
        self.tv = ttk.Treeview(self, columns=colonne, show='headings', **kw)
        for c, w in zip(colonne, larghezze):
            self.tv.heading(c, text=c, command=lambda c=c: self.ordina(c))
            self.tv.column(c, width=w, stretch=w > 150, anchor='w')
        ys = ttk.Scrollbar(self, orient='vertical', command=self.tv.yview)
        xs = ttk.Scrollbar(self, orient='horizontal', command=self.tv.xview)
        self.tv.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self.tv.grid(row=0, column=0, sticky='nsew')
        ys.grid(row=0, column=1, sticky='ns')
        xs.grid(row=1, column=0, sticky='ew')
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)
        self._desc = {}

    def riempi(self, righe, tags=None):
        self.tv.delete(*self.tv.get_children())
        for i, r in enumerate(righe):
            self.tv.insert('', 'end', iid=str(i), values=[('' if v is None else v) for v in r],
                           tags=(tags[i],) if tags and tags[i] else ())

    def ordina(self, col):
        d = self._desc.get(col, False)
        items = [(self.tv.set(k, col), k) for k in self.tv.get_children('')]

        def chiave(x):
            try:
                return (0, float(x[0]), '')
            except ValueError:
                return (1, 0, x[0].lower())
        items.sort(key=chiave, reverse=d)
        for i, (_v, k) in enumerate(items):
            self.tv.move(k, '', i)
        self._desc[col] = not d


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(TITOLO)
        self.geometry('1250x760')
        self.minsize(900, 500)
        self.ris = None
        self.precedente = None
        self.confronto = None
        self.zap = None
        self.verificati = {}
        self.ctr = []
        self.coda = queue.Queue()
        self.lingue_var = {}
        self._costruisci()

    # ------------------------------------------------------------------------------------------ layout
    def _costruisci(self):
        st = ttk.Style(self)
        try:
            st.theme_use('vista' if sys.platform == 'win32' else 'clam')
        except tk.TclError:
            pass
        top = ttk.Frame(self, padding=8)
        top.pack(fill='x')
        ttk.Button(top, text='Apri progetto (.zap)…', command=self.apri).pack(side='left')
        self.lbl_file = ttk.Label(top, text='Nessun progetto aperto', foreground='#555')
        self.lbl_file.pack(side='left', padx=10)
        self.btn_xls = ttk.Button(top, text='Esporta Excel…', command=self.esporta, state='disabled')
        self.btn_xls.pack(side='right')
        self.fr_lingue = ttk.Frame(top)
        self.fr_lingue.pack(side='right', padx=12)

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill='both', expand=True, padx=8)

        # Allarmi
        f = ttk.Frame(self.nb, padding=4)
        flt = ttk.Frame(f)
        flt.pack(fill='x', pady=(0, 4))
        ttk.Label(flt, text='Cerca:').pack(side='left')
        self.cerca = tk.StringVar()
        self.cerca.trace_add('write', lambda *a: self.mostra_allarmi())
        ttk.Entry(flt, textvariable=self.cerca, width=40).pack(side='left', padx=4)
        ttk.Label(flt, text='CPU:').pack(side='left', padx=(12, 0))
        self.cpu = tk.StringVar(value='Tutte')
        self.cb_cpu = ttk.Combobox(flt, textvariable=self.cpu, state='readonly', width=18, values=['Tutte'])
        self.cb_cpu.pack(side='left', padx=4)
        self.cb_cpu.bind('<<ComboboxSelected>>', lambda e: self.mostra_allarmi())
        ttk.Label(flt, text='Classe:').pack(side='left', padx=(12, 0))
        self.classe = tk.StringVar(value='Tutte')
        self.cb_classe = ttk.Combobox(flt, textvariable=self.classe, state='readonly', width=18, values=['Tutte'])
        self.cb_classe.pack(side='left', padx=4)
        self.cb_classe.bind('<<ComboboxSelected>>', lambda e: self.mostra_allarmi())
        self.lbl_n = ttk.Label(flt, text='')
        self.lbl_n.pack(side='right')
        self.t_all = Tabella(f, ('CPU', 'N°', 'Classe', 'Testo', 'Istanza'), (90, 55, 120, 650, 260))
        self.t_all.pack(fill='both', expand=True)
        self.nb.add(f, text='Allarmi')

        # Controlli
        f = ttk.Frame(self.nb, padding=4)
        bar = ttk.Frame(f)
        bar.pack(fill='x', pady=(0, 4))
        ttk.Button(bar, text='Segna verificato', command=lambda: self.segna(True)).pack(side='left')
        ttk.Button(bar, text='Togli verificato', command=lambda: self.segna(False)).pack(side='left', padx=4)
        ttk.Label(bar, text='Nota:').pack(side='left', padx=(12, 0))
        self.nota = tk.StringVar()
        ttk.Entry(bar, textvariable=self.nota, width=50).pack(side='left', padx=4)
        self.mostra_ver = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text='Mostra i verificati', variable=self.mostra_ver,
                        command=self.mostra_controlli).pack(side='left', padx=12)
        self.lbl_ctr = ttk.Label(bar, text='')
        self.lbl_ctr.pack(side='right')
        self.t_ctr = Tabella(f, ('Gravità', 'Categoria', 'CPU', 'N°', 'Istanza', 'Avviso', 'Verificato', 'Nota'),
                             (110, 220, 80, 50, 200, 520, 70, 200), selectmode='extended')
        self.t_ctr.tv.tag_configure('g1', background='#F8CBAD')
        self.t_ctr.tv.tag_configure('g2', background='#FFE699')
        self.t_ctr.tv.tag_configure('ok', background='#E2EFDA')
        self.t_ctr.pack(fill='both', expand=True)
        ttk.Label(f, text='Seleziona una o più righe, scrivi eventualmente una nota e premi "Segna verificato". '
                          'Le spunte vengono salvate accanto al progetto e restano valide nelle estrazioni successive.',
                  foreground='#555').pack(anchor='w', pady=(4, 0))
        self.nb.add(f, text='Controlli')

        self.t_tr = self._scheda('Traduzioni mancanti', ('Lingua', 'CPU', 'N°', 'Istanza', 'Testo (lingua base)'),
                                 (70, 90, 55, 260, 700))
        self.t_ng = self._scheda('Non generati', ('CPU', 'N°', 'Istanza', 'Testo', 'Esclusione', 'Motivo'),
                                 (90, 55, 240, 480, 130, 380))
        self.t_ris = self._scheda('Riserve', ('CPU', 'N°', 'Istanza', 'Testo'), (90, 55, 300, 750))
        self.t_cf = self._scheda('Confronto', ('Modifica', 'CPU', 'N°', 'Istanza', 'Prima', 'Dopo'),
                                 (80, 90, 55, 240, 420, 420))

        bot = ttk.Frame(self, padding=(8, 4))
        bot.pack(fill='x')
        self.pb = ttk.Progressbar(bot, mode='indeterminate', length=200)
        self.pb.pack(side='right')
        self.stato = ttk.Label(bot, text='Apri un archivio di progetto TIA Portal (.zap15 … .zap21).')
        self.stato.pack(side='left')

    def _scheda(self, titolo, col, larg):
        f = ttk.Frame(self.nb, padding=4)
        t = Tabella(f, col, larg)
        t.pack(fill='both', expand=True)
        self.nb.add(f, text=titolo)
        return t

    # ------------------------------------------------------------------------------------------ estrazione
    def apri(self):
        p = filedialog.askopenfilename(title='Archivio del progetto TIA Portal',
                                       filetypes=[('Archivi TIA Portal', '*.zap*'), ('Tutti i file', '*.*')])
        if not p:
            return
        self.zap = p
        self.lbl_file.config(text=os.path.basename(p), foreground='#000')
        self.btn_xls.config(state='disabled')
        self.pb.start(12)
        self.t0 = time.time()
        self.stato.config(text='Lettura del progetto in corso…')
        threading.Thread(target=self._lavoro, args=(p,), daemon=True).start()
        self.after(200, self._controlla)

    def _lavoro(self, p):
        try:
            self.coda.put(('ok', esegui_estrazione(p)))
        except Exception:
            self.coda.put(('err', traceback.format_exc()))

    def _controlla(self):
        try:
            esito, dato = self.coda.get_nowait()
        except queue.Empty:
            self.stato.config(text='Lettura del progetto in corso… %d s' % (time.time() - self.t0))
            self.after(300, self._controlla)
            return
        self.pb.stop()
        if esito == 'err':
            self.stato.config(text='Errore durante la lettura del progetto.')
            messagebox.showerror(TITOLO, 'Non è stato possibile leggere il progetto.\n\n' + dato[-1500:])
            return
        self.ris = report.Risultato(dato, self.zap)
        self.verificati = report.carica_verificati(report.percorso_verificati(self.zap))
        self.confronto = None
        try:
            prec = report.estrazione_precedente(self.zap)
            if prec:
                import json
                with open(prec, encoding='utf-8') as fh:
                    self.confronto = report.confronta(report.Risultato(json.load(fh)), self.ris)
            report.salva_estrazione(self.zap, dato)
        except Exception:
            traceback.print_exc()
        self._aggiorna_tutto()
        self.btn_xls.config(state='normal')
        self.stato.config(text='Fatto in %d s: %d allarmi documentati, %d non generati, %d riserve.' % (
            time.time() - self.t0, len(self.ris.documentati), len(self.ris.non_generati), len(self.ris.riserve)))

    # ------------------------------------------------------------------------------------------ viste
    def _aggiorna_tutto(self):
        r = self.ris
        for w in self.fr_lingue.winfo_children():
            w.destroy()
        self.lingue_var = {}
        ttk.Label(self.fr_lingue, text='Lingue:').pack(side='left')
        for l in r.languages:
            v = tk.BooleanVar(value=True)
            self.lingue_var[l] = v
            ttk.Checkbutton(self.fr_lingue, text=l, variable=v, command=self.mostra_traduzioni).pack(side='left')
        cpus = sorted({a.get('cpu') or '' for a in r.documentati})
        self.cb_cpu.config(values=['Tutte'] + cpus)
        self.cpu.set('Tutte')
        classi = sorted({a.get('class_name') or '' for a in r.documentati})
        self.cb_classe.config(values=['Tutte'] + classi)
        self.classe.set('Tutte')
        self.mostra_allarmi()
        self.mostra_controlli()
        self.mostra_traduzioni()
        key = lambda a: (a.get('cpu') or '', a.get('number') or 0)
        righe = []
        for a in sorted(r.non_generati, key=key):
            tutto = not a.get('activatable', True)
            motivo = '; '.join(w for w in a.get('warnings') or [] if 'non attivabile' in w or 'senza sensore' in w or 'non generabili' in w)
            for t in a.get('variants_excluded') or report.all_texts(a):
                righe.append((a.get('cpu'), a.get('number'), a.get('instance'), t,
                              'allarme intero' if tutto else 'solo questa variante', motivo))
        self.t_ng.riempi(righe)
        self.t_ris.riempi([(a.get('cpu'), a.get('number'), a.get('instance'), report.all_texts(a)[0])
                           for a in sorted(r.riserve, key=key)])
        righe = []
        if self.confronto:
            c = self.confronto
            righe += [('nuovo', a.get('cpu'), a.get('number'), a.get('instance'), '', ' / '.join(report.all_texts(a)))
                      for a in c['nuovi']]
            righe += [('tolto', a.get('cpu'), a.get('number'), a.get('instance'), ' / '.join(report.all_texts(a)), '')
                      for a in c['tolti']]
            righe += [('cambiato', n.get('cpu'), n.get('number'), n.get('instance'), ' / '.join(report.all_texts(o)),
                       ' / '.join(report.all_texts(n))) for o, n in c['cambiati']]
        self.t_cf.riempi(righe)
        n = len(righe)
        self.nb.tab(5, text='Confronto (%d)' % n if self.confronto else 'Confronto')
        self.nb.tab(3, text='Non generati (%d)' % len(r.non_generati))
        self.nb.tab(4, text='Riserve (%d)' % len(r.riserve))

    def lingue(self):
        return [l for l, v in self.lingue_var.items() if v.get()]

    def mostra_allarmi(self):
        if not self.ris:
            return
        q = self.cerca.get().strip().lower()
        righe = []
        for a in sorted(self.ris.documentati, key=lambda a: (a.get('cpu') or '', a.get('number') or 0)):
            if self.cpu.get() not in ('Tutte', a.get('cpu')):
                continue
            if self.classe.get() not in ('Tutte', a.get('class_name')):
                continue
            for t in report.all_texts(a):
                riga = (a.get('cpu'), a.get('number'), a.get('class_name'), t, a.get('instance'))
                if q and q not in ' '.join(str(x) for x in riga).lower():
                    continue
                righe.append(riga)
        self.t_all.riempi(righe)
        self.lbl_n.config(text='%d messaggi' % len(righe))

    def mostra_controlli(self):
        if not self.ris:
            return
        self.ctr = [c for c in self.ris.controlli(self.verificati) if self.mostra_ver.get() or not c['verificato']]
        self.t_ctr.riempi([(report.GRAVITA[c['gravita']], c['categoria'], c['cpu'], c['numero'], c['istanza'],
                            c['avviso'], 'sì' if c['verificato'] else '', c['nota']) for c in self.ctr],
                          tags=['ok' if c['verificato'] else 'g%d' % c['gravita'] for c in self.ctr])
        tutti = self.ris.controlli(self.verificati)
        aperti = sum(1 for c in tutti if not c['verificato'])
        self.lbl_ctr.config(text='%d avvisi, %d da verificare' % (len(tutti), aperti))
        self.nb.tab(1, text='Controlli (%d)' % aperti)

    def mostra_traduzioni(self):
        if not self.ris:
            return
        tr = self.ris.traduzioni()
        righe = []
        for l in self.lingue():
            for a in sorted(tr.get(l, []), key=lambda a: (a.get('cpu') or '', a.get('number') or 0)):
                righe.append((l, a.get('cpu'), a.get('number'), a.get('instance'), report.all_texts(a)[0]))
        self.t_tr.riempi(righe)
        self.nb.tab(2, text='Traduzioni mancanti (%d)' % len(righe))

    # ------------------------------------------------------------------------------------------ azioni
    def segna(self, si):
        sel = self.t_ctr.tv.selection()
        if not sel:
            messagebox.showinfo(TITOLO, 'Seleziona prima una o più righe nella tabella.')
            return
        for iid in sel:
            c = self.ctr[int(iid)]
            d = self.verificati.setdefault(c['chiave'], {})
            if si:
                d[c['avviso']] = dict(nota=self.nota.get().strip() or c['nota'], chi=getpass.getuser(),
                                      data=datetime.date.today().isoformat())
            else:
                d.pop(c['avviso'], None)
        try:
            report.salva_verificati(report.percorso_verificati(self.zap), self.verificati)
        except OSError as e:
            messagebox.showerror(TITOLO, 'Non riesco a salvare le spunte:\n%s' % e)
        self.nota.set('')
        self.mostra_controlli()

    def esporta(self):
        if not self.ris:
            return
        base = os.path.splitext(os.path.basename(self.zap))[0]
        p = filedialog.asksaveasfilename(title='Salva elenco allarmi', defaultextension='.xlsx',
                                         initialdir=os.path.dirname(self.zap),
                                         initialfile='Allarmi_%s.xlsx' % base, filetypes=[('Excel', '*.xlsx')])
        if not p:
            return
        try:
            report.esporta_excel(p, self.ris, self.lingue() or self.ris.languages, self.verificati,
                                 self.confronto, progetto=os.path.basename(self.zap))
        except PermissionError:
            messagebox.showerror(TITOLO, 'Il file è aperto in Excel: chiudilo e riprova.')
            return
        self.stato.config(text='Excel salvato: %s' % p)
        if sys.platform == 'win32' and messagebox.askyesno(TITOLO, 'File salvato. Vuoi aprirlo?'):
            os.startfile(p)


def main():
    App().mainloop()


if __name__ == '__main__':
    main()
