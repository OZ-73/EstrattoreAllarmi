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
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, ttk

try:
    from . import regole, report, zap21_alarms
except ImportError:          # avvio diretto (python app.py)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import regole
    import report
    import zap21_alarms

VERSIONE = '1.0'
TITOLO = 'Estrattore Allarmi TIA Portal'


def carica_regole(zap_path):
    """(regole unite, file usati, errori)"""
    az = regole.crea_aziendale_se_manca() or regole.percorso_aziendale()
    pr = regole.percorso_progetto(zap_path)
    r_az, e_az = regole.carica(az)
    r_pr, e_pr = regole.carica(pr)
    return regole.unisci(r_pr, r_az), [az, pr], e_az + e_pr


def esegui_estrazione(path, regole_unite=None, avanzamento=None):
    """estrazione in uno stato pulito del motore (variabili globali azzerate a ogni progetto)"""
    eng = importlib.reload(zap21_alarms)
    eng.PLACEHOLDER_MODE = 'doc'
    eng.PROGRESS = avanzamento
    if regole_unite is not None:
        eng.set_rules(regole_unite)
    return eng.extract(path)


def _naturale(v):
    try:
        return (0, float(v), '')
    except (TypeError, ValueError):
        return (1, 0, str(v or '').lower())


FILTRI_TESTI = ('Tutti i testi', 'Mancanti o uguali alla lingua base', 'Solo mancanti')


class Tabella(ttk.Frame):
    """Treeview con barre di scorrimento. Clic sul titolo di una colonna: passa al modo di ordinamento successivo
    (di base crescente / decrescente; colonne con modi propri, es. Classe: A-Z, Z-A, priorita' alta, bassa)."""

    def __init__(self, master, colonne, larghezze, ordini=None, **kw):
        super().__init__(master)
        self.colonne = list(colonne)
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
        self.ordini = ordini or {}
        self.righe, self.extra = [], []
        self.prim = None            # (colonna, indice del modo): chiave principale (colonne con modi propri)
        self.sec = None             # (colonna, indice del modo): chiave secondaria
        self.pre = None             # (colonna, indice del modo): chiave davanti a tutte (es. CPU)
        self.pre_col = None         # colonna che controlla la chiave 'pre' (clic: crescente, decrescente, nessuna)
        self._tip, self._tip_key, self._tip_job = None, None, None
        self.tv.bind('<Motion>', self._muovi, add='+')
        self.tv.bind('<Leave>', lambda e: self._nascondi(), add='+')
        self.tv.bind('<ButtonPress>', lambda e: self._nascondi(), add='+')
        self.tv.bind('<MouseWheel>', lambda e: self._nascondi(), add='+')

    # suggerimento con il testo completo della cella quando e' troncato (come in Esplora risorse)
    def _nascondi(self):
        if self._tip_job:
            self.after_cancel(self._tip_job)
            self._tip_job = None
        if self._tip:
            self._tip.destroy()
            self._tip = None
        self._tip_key = None

    def _muovi(self, ev):
        riga = self.tv.identify_row(ev.y)
        col = self.tv.identify_column(ev.x)
        if self.tv.identify_region(ev.x, ev.y) != 'cell' or not riga:
            self._nascondi()
            return
        key = (riga, col)
        if key == self._tip_key:
            return
        self._nascondi()
        self._tip_key = key
        self._tip_job = self.after(500, lambda: self._mostra(riga, col, ev.x_root, ev.y_root))

    def _mostra(self, riga, col, x, y):
        self._tip_job = None
        try:
            i = int(col.lstrip('#')) - 1
            testo = str(self.tv.item(riga, 'values')[i])
            larg = self.tv.column(self.colonne[i], 'width')
            if not testo or tkfont.nametofont('TkDefaultFont').measure(testo) + 12 <= larg:
                return
        except (ValueError, IndexError, tk.TclError):
            return
        t = tk.Toplevel(self)
        t.wm_overrideredirect(True)
        t.wm_geometry('+%d+%d' % (x + 14, y + 18))
        tk.Label(t, text=testo, justify='left', background='#FFFFE1', relief='solid', borderwidth=1,
                 wraplength=700, padx=4, pady=2).pack()
        self._tip = t

    def modi(self, col):
        if col in self.ordini:
            return self.ordini[col]
        i = self.colonne.index(col)
        k = lambda r, x, i=i: _naturale(r[i])
        return [('\u25b2', k, False), ('\u25bc', k, True)]

    def riempi(self, righe, tags=None, extra=None):
        self.righe = list(righe)
        self.extra = list(extra) if extra else [{} for _ in self.righe]
        self.tv.delete(*self.tv.get_children())
        for i, r in enumerate(self.righe):
            self.tv.insert('', 'end', iid=str(i), values=[('' if v is None else v) for v in r],
                           tags=(tags[i],) if tags and tags[i] else ())
        if self.prim or self.sec or self.pre:
            self._applica()

    def ordina(self, col):
        """Le colonne con modi propri (es. Classe) sono la chiave principale: il ciclo dei clic e' A-Z, Z-A, ... e
        infine 'nessuno'. Le altre colonne ordinano dentro il gruppo scelto (chiave secondaria)."""
        if col == self.pre_col:
            n = len(self.modi(col)) + 1
            m = (self.pre[1] + 1) % n if self.pre else 0
            self.pre = (col, m) if m < n - 1 else None
        elif col in self.ordini:
            n = len(self.modi(col)) + 1                       # +1: nessun ordine principale
            m = (self.prim[1] + 1) % n if self.prim and self.prim[0] == col else 0
            self.prim = (col, m) if m < n - 1 else None
        else:
            self.sec = ((col, (self.sec[1] + 1) % len(self.modi(col)))
                        if self.sec and self.sec[0] == col else (col, 0))
        self._applica()

    def ordine_di(self, righe, extra):
        """indici delle righe nell'ordine scelto (stesse chiavi usate per la tabella: serve anche all'esportazione)"""
        ordine = list(range(len(righe)))
        for col, m in [k for k in (self.sec, self.prim, self.pre) if k]:   # prima la meno importante (ordinamento stabile)
            etichetta, chiave, inv = self.modi(col)[m]
            ordine.sort(key=lambda i: chiave(righe[i], extra[i]), reverse=inv)
        return ordine

    def _applica(self):
        ordine = self.ordine_di(self.righe, self.extra)
        for pos, i in enumerate(ordine):
            self.tv.move(str(i), '', pos)
        for c in self.colonne:
            t = c
            if self.prim and self.prim[0] == c:
                t = '%s  1\u00b0 %s' % (c, self.modi(c)[self.prim[1]][0]) if self.sec else '%s  %s' % (c, self.modi(c)[self.prim[1]][0])
            elif self.pre and self.pre[0] == c:
                t = '%s  %s' % (c, self.modi(c)[self.pre[1]][0])
            elif self.sec and self.sec[0] == c:
                t = '%s  %s%s' % (c, '2\u00b0 ' if self.prim else '', self.modi(c)[self.sec[1]][0])
            self.tv.heading(c, text=t)


class App(tk.Tk):
    def _icona(self):
        """icona della finestra (barra del titolo e barra delle applicazioni); se manca resta quella predefinita"""
        base = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
        try:
            if os.name == 'nt':
                self.iconbitmap(default=os.path.join(base, 'estrattore' if hasattr(sys, '_MEIPASS') else '', 'icona.ico'))
            else:
                self._img_icona = tk.PhotoImage(file=os.path.join(base, 'estrattore' if hasattr(sys, '_MEIPASS') else '', 'icona.png'))
                self.iconphoto(True, self._img_icona)
        except Exception:
            pass

    def __init__(self):
        super().__init__()
        self.title(TITOLO)
        self._icona()
        self.geometry('1250x760')
        self.minsize(900, 500)
        self.ris = None
        self.precedente = None
        self.confronto = None
        self.estrazione_corrente = None   # file salvato per l'estrazione appena fatta
        self.base_scelta = None           # (zap, percorso) scelto a mano; None = penultima estrazione (automatico)
        self.zap = None
        self.verificati = {}
        self.ctr = []
        self.coda = queue.Queue()
        self.lingue_var = {}
        self.regole_unite, self.file_regole, self.errori_regole = None, [], []
        self.domande = []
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
        self.lbl_file = ttk.Label(top, text='Nessun progetto aperto', foreground='#555', font=('Segoe UI', 12, 'bold'))
        self.lbl_file.pack(side='left', padx=10)
        self.btn_xls = ttk.Button(top, text='Esporta Excel…', command=self.esporta, state='disabled')
        self.btn_xls.pack(side='right')
        self.fr_lingue = ttk.Frame(top)
        self.fr_lingue.pack(side='right', padx=12)
        top2 = ttk.Frame(self, padding=(8, 0, 8, 4))
        top2.pack(fill='x')
        ttk.Button(top2, text='Regole…', command=self.finestra_regole).pack(side='left')
        self.lbl_regole = ttk.Label(top2, text='', foreground='#555')
        self.lbl_regole.pack(side='left', padx=10)
        self.btn_riestrai = ttk.Button(top2, text='Rileggi il progetto', command=self.riestrai, state='disabled')
        self.btn_riestrai.pack(side='right')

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
        nat = lambda r, x: _naturale(r[2])
        prio = lambda r, x: (x.get('prio') or 0, _naturale(r[2]))
        self.t_all = Tabella(f, ('CPU', 'N°', 'Classe', 'Testo', 'Istanza', 'Dove'), (115, 55, 190, 540, 240, 420),
                             ordini={'Classe': [('A\u2192Z', nat, False), ('Z\u2192A', nat, True),
                                                ('priorità alta prima', prio, True),
                                                ('priorità bassa prima', prio, False)]})
        # ordine predefinito: CPU, poi priorita' alta prima (Classe), poi testo in ordine alfabetico (clic su N° = per numero)
        self.t_all.pre_col = 'CPU'
        self.t_all.pre, self.t_all.prim, self.t_all.sec = ('CPU', 0), ('Classe', 2), ('Testo', 0)
        self.t_all.pack(fill='both', expand=True)
        self.nb.add(f, text='Allarmi')
        self.tab_all = f

        # Controlli
        f = ttk.Frame(self.nb, padding=4)
        bar = ttk.Frame(f)
        bar.pack(fill='x', pady=(0, 4))
        ttk.Button(bar, text='Segna verificato', command=lambda: self.segna(True)).pack(side='left')
        ttk.Button(bar, text='Togli verificato', command=lambda: self.segna(False)).pack(side='left', padx=4)
        ttk.Button(bar, text='Parola corretta', command=self.parola_corretta).pack(side='left', padx=(12, 0))
        ttk.Label(bar, text='Nota:').pack(side='left', padx=(12, 0))
        self.nota = tk.StringVar()
        ttk.Entry(bar, textvariable=self.nota, width=50).pack(side='left', padx=4)
        self.mostra_ver = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text='Mostra i verificati', variable=self.mostra_ver,
                        command=self.mostra_controlli).pack(side='left', padx=12)
        self.nascosti = set()      # categorie di avvisi disattivate (filtro temporaneo)
        self.btn_tipi = ttk.Button(bar, text='Tipi di avviso…', command=self.scegli_tipi)
        self.btn_tipi.pack(side='left')
        self.lbl_ctr = ttk.Label(bar, text='')
        self.lbl_ctr.pack(side='right')
        gr = lambda r, x: x.get('grav') or 9
        self.t_ctr = Tabella(f, ('Gravità', 'Categoria', 'CPU', 'N°', 'Istanza', 'Avviso', 'Verificato', 'Nota', 'Dove'),
                             (110, 220, 80, 50, 200, 520, 70, 200, 420), selectmode='extended',
                             ordini={'Gravità': [('più gravi prima', gr, False), ('meno gravi prima', gr, True)]})
        self.t_ctr.tv.tag_configure('g1', background='#F8CBAD')
        self.t_ctr.tv.tag_configure('g2', background='#FFE699')
        self.t_ctr.tv.tag_configure('ok', background='#E2EFDA')
        self.t_ctr.pack(fill='both', expand=True)
        ttk.Label(f, text='Seleziona una o più righe, scrivi eventualmente una nota e premi "Segna verificato". '
                          'Le spunte vengono salvate accanto al progetto e restano valide nelle estrazioni successive.',
                  foreground='#555').pack(anchor='w', pady=(4, 0))
        self.nb.add(f, text='Controlli')
        self.tab_ctr = f

        # Domande
        f = ttk.Frame(self.nb, padding=4)
        ttk.Label(f, text='Blocchi con allarmi che nessuna regola copre e per i quali il ruolo cambia il risultato. '
                          'Finché non rispondi vengono trattati come generici (allarmi sempre generabili).',
                  foreground='#555').pack(anchor='w', pady=(0, 4))
        self.t_dom = Tabella(f, ('Blocco', 'Perché', 'Allarmi', 'Esempi'), (180, 330, 60, 600))
        self.t_dom.pack(fill='both', expand=True)
        bar = ttk.Frame(f)
        bar.pack(fill='x', pady=(4, 0))
        ttk.Label(bar, text='Ruolo:').pack(side='left')
        self.dom_ruolo = tk.StringVar(value='attuatore')
        ttk.Combobox(bar, textvariable=self.dom_ruolo, state='readonly', width=11,
                     values=list(regole.RUOLI)).pack(side='left', padx=4)
        self.dom_dove = tk.StringVar(value='azienda')
        ttk.Radiobutton(bar, text='per tutti i progetti', variable=self.dom_dove, value='azienda').pack(side='left', padx=(10, 0))
        ttk.Radiobutton(bar, text='solo per questo progetto', variable=self.dom_dove, value='progetto').pack(side='left')
        ttk.Label(bar, text='Nota:').pack(side='left', padx=(10, 0))
        self.dom_nota = tk.StringVar()
        ttk.Entry(bar, textvariable=self.dom_nota, width=40).pack(side='left', padx=4)
        ttk.Button(bar, text='Rispondi', command=self.rispondi).pack(side='left', padx=6)
        ttk.Label(f, text="Usi ambigui: variabili assegnate in piu' punti del blocco che finiscono nel testo di un allarme. "
                          "Scegli quale assegnazione vale: la scelta diventa una regola.",
                  foreground='#555').pack(anchor='w', pady=(10, 4))
        self.t_amb = Tabella(f, ('Blocco', 'Variabile', 'Assegnata in', 'Allarmi', 'Esempi'), (160, 130, 340, 60, 480), height=6)
        self.t_amb.pack(fill='both', expand=True)
        self.t_amb.tv.bind('<<TreeviewSelect>>', lambda e: self._amb_sel())
        bar2 = ttk.Frame(f)
        bar2.pack(fill='x', pady=(4, 0))
        ttk.Label(bar2, text='Vale:').pack(side='left')
        self.amb_scelta = tk.StringVar()
        self.cb_amb = ttk.Combobox(bar2, textvariable=self.amb_scelta, state='readonly', width=36, values=[])
        self.cb_amb.pack(side='left', padx=4)
        self.amb_dove = tk.StringVar(value='progetto')
        ttk.Radiobutton(bar2, text='per tutti i progetti', variable=self.amb_dove, value='azienda').pack(side='left', padx=(10, 0))
        ttk.Radiobutton(bar2, text='solo per questo progetto', variable=self.amb_dove, value='progetto').pack(side='left')
        ttk.Button(bar2, text='Scegli', command=self.scegli_assegnazione).pack(side='left', padx=6)
        self.nb.add(f, text='Domande')
        self.tab_dom = f

        self.t_tr = self._scheda('Traduzioni mancanti', ('Lingua', 'CPU', 'N°', 'Istanza', 'Testo (lingua base)'),
                                 (70, 90, 55, 260, 700))
        # Testi: controllo delle traduzioni, una lingua alla volta accanto al testo nella lingua base
        f = ttk.Frame(self.nb, padding=4)
        flt = ttk.Frame(f)
        flt.pack(fill='x', pady=(0, 4))
        ttk.Label(flt, text='Lingua:').pack(side='left')
        self.txt_lingua = tk.StringVar()
        self.cb_txt_lingua = ttk.Combobox(flt, textvariable=self.txt_lingua, state='readonly', width=8, values=[])
        self.cb_txt_lingua.pack(side='left', padx=4)
        self.cb_txt_lingua.bind('<<ComboboxSelected>>', lambda e: self.mostra_testi())
        ttk.Label(flt, text='Mostra:').pack(side='left', padx=(12, 0))
        self.txt_filtro = tk.StringVar(value=FILTRI_TESTI[0])
        cb = ttk.Combobox(flt, textvariable=self.txt_filtro, state='readonly', width=34, values=FILTRI_TESTI)
        cb.pack(side='left', padx=4)
        cb.bind('<<ComboboxSelected>>', lambda e: self.mostra_testi())
        ttk.Label(flt, text='Cerca:').pack(side='left', padx=(12, 0))
        self.txt_cerca = tk.StringVar()
        self.txt_cerca.trace_add('write', lambda *a: self.mostra_testi())
        ttk.Entry(flt, textvariable=self.txt_cerca, width=30).pack(side='left', padx=4)
        self.lbl_txt = ttk.Label(flt, text='')
        self.lbl_txt.pack(side='right')
        self.t_txt = Tabella(f, ('CPU', 'N°', 'Istanza', 'Testo (lingua base)', 'Traduzione'), (90, 55, 220, 520, 520))
        self.t_txt.tv.tag_configure('manca', background='#F8CBAD')
        self.t_txt.tv.tag_configure('uguale', background='#FFE699')
        self.t_txt.pack(fill='both', expand=True)
        self.nb.add(f, text='Testi')
        self.tab_txt = f

        f = ttk.Frame(self.nb, padding=4)
        flt = ttk.Frame(f)
        flt.pack(fill='x', pady=(0, 4))
        ttk.Label(flt, text='Cerca componente:').pack(side='left')
        self.cerca_comp = tk.StringVar()
        self.cerca_comp.trace_add('write', lambda *a: self.mostra_componenti())
        ttk.Entry(flt, textvariable=self.cerca_comp, width=30).pack(side='left', padx=4)
        ttk.Label(flt, text='Indice per componente dello schema: per ogni riferimento, gli allarmi che lo citano.',
                  foreground='#555').pack(side='left', padx=12)
        rk = lambda r, x: report._chiave_rif(str(r[0]))
        self.t_comp = Tabella(f, ('Riferimento', 'CPU', 'N°', 'Testo', 'Istanza', 'Dove'), (100, 110, 55, 520, 240, 420),
                              ordini={'Riferimento': [('\u25b2', rk, False), ('\u25bc', rk, True)]})
        self.t_comp.pack(fill='both', expand=True)
        self.nb.add(f, text='Componenti')
        self.tab_comp = f
        self.t_ng = self._scheda('Non generati', ('CPU', 'N°', 'Istanza', 'Testo', 'Esclusione', 'Motivo', 'Dove'),
                                 (90, 55, 240, 440, 130, 330, 420))
        self.t_ris = self._scheda('Riserve', ('CPU', 'N°', 'Istanza', 'Testo'), (90, 55, 300, 750))
        self.t_cf = self._scheda('Confronto', ('Modifica', 'CPU', 'N°', 'Istanza', 'Differenza', 'Prima', 'Dopo'),
                                 (80, 90, 55, 240, 380, 300, 300))
        self.tab_tr, self.tab_ng, self.tab_ris, self.tab_cf = (self.t_tr.master, self.t_ng.master,
                                                               self.t_ris.master, self.t_cf.master)
        bar = ttk.Frame(self.tab_cf)
        bar.pack(side='top', fill='x', pady=(0, 4), before=self.t_cf)
        ttk.Label(bar, text='Confronta con:').pack(side='left')
        self.base_var = tk.StringVar()
        self.cb_base = ttk.Combobox(bar, textvariable=self.base_var, state='readonly', width=60)
        self.cb_base.pack(side='left', padx=4)
        self.cb_base.bind('<<ComboboxSelected>>', lambda e: self._cambia_base())
        self.btn_rif = ttk.Button(bar, text='Salva come riferimento…', command=self.salva_come_riferimento,
                                  state='disabled')
        self.btn_rif.pack(side='left', padx=4)
        self.btn_ver = ttk.Button(bar, text='Gestisci versioni…', command=self.gestisci_versioni, state='disabled')
        self.btn_ver.pack(side='left')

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
        self.riestrai()

    def riestrai(self):
        if not self.zap:
            return
        try:
            regole.prepara_cartella(self.zap)
        except OSError:
            pass
        self.regole_unite, self.file_regole, self.errori_regole = carica_regole(self.zap)
        self._mostra_regole()
        if self.errori_regole:
            messagebox.showwarning(TITOLO, 'Nei file delle regole ci sono errori (le voci sbagliate vengono '
                                           'ignorate):\n\n' + '\n'.join(self.errori_regole[:15]))
        self.btn_xls.config(state='disabled')
        self.btn_riestrai.config(state='disabled')
        self.avanz = None
        self.pb.config(mode='indeterminate', value=0)
        self.pb.start(12)
        self.t0 = time.time()
        self.stato.config(text='Lettura del progetto in corso…')
        threading.Thread(target=self._lavoro, args=(self.zap, self.regole_unite), daemon=True).start()
        self.after(200, self._controlla)

    def _lavoro(self, p, reg):
        try:
            def avanz(fatti, tot):
                self.avanz = (fatti, tot)
            self.coda.put(('ok', esegui_estrazione(p, reg, avanz)))
        except Exception:
            self.coda.put(('err', traceback.format_exc()))

    def _mostra_regole(self):
        az, pr = self.file_regole
        t = 'Regole: aziendali %s' % ('✓' if os.path.exists(az) else '(assenti)')
        t += ' · progetto %s' % (os.path.basename(os.path.dirname(pr)) + '\\regole.yaml' if os.path.exists(pr)
                                  else '(nessuna)')
        if self.errori_regole:
            t += ' · %d errori nei file' % len(self.errori_regole)
        self.lbl_regole.config(text=t, foreground='#B00' if self.errori_regole else '#555')

    def _controlla(self):
        try:
            esito, dato = self.coda.get_nowait()
        except queue.Empty:
            av = getattr(self, 'avanz', None)
            if av and av[1]:
                if str(self.pb.cget('mode')) != 'determinate':
                    self.pb.stop()
                    self.pb.config(mode='determinate', maximum=av[1])
                self.pb.config(value=av[0])
                self.stato.config(text='Risoluzione degli allarmi: %d di %d (%d%%) · %d s' % (
                    av[0], av[1], 100 * av[0] // av[1], time.time() - self.t0))
            else:
                self.stato.config(text='Lettura dell\'archivio e del programma… %d s' % (time.time() - self.t0))
            self.after(300, self._controlla)
            return
        self.pb.stop()
        self.pb.config(mode='determinate', value=0)
        self.btn_riestrai.config(state='normal')
        if esito == 'err':
            self.stato.config(text='Errore durante la lettura del progetto.')
            messagebox.showerror(TITOLO, 'Non è stato possibile leggere il progetto.\n\n' + dato[-1500:])
            return
        self.parole = regole.carica_parole(regole.percorso_parole_aziendali(), regole.percorso_parole_progetto(self.zap))
        self.ris = report.Risultato(dato, self.zap, self.parole)
        self.verificati = report.carica_verificati(report.percorso_verificati(self.zap))
        self.confronto = None
        try:
            self.estrazione_corrente = report.salva_estrazione(self.zap, dato)
        except Exception:
            self.estrazione_corrente = None
            traceback.print_exc()
        if self.base_scelta and self.base_scelta[0] != self.zap:
            self.base_scelta = None
        self._calcola_confronto()
        self._aggiorna_tutto()
        self.btn_ver.config(state='normal')
        self.btn_rif.config(state='normal' if self.estrazione_corrente else 'disabled')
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
        base = next((a.get('base_language') for a in r.documentati if a.get('base_language')), None)
        altre = [l for l in r.languages if l != base]
        self.cb_txt_lingua.config(values=altre)
        self.txt_lingua.set(altre[0] if altre else '')
        self.mostra_testi()
        key = lambda a: (a.get('cpu') or '', a.get('number') or 0)
        righe = []
        for a in sorted(r.non_generati, key=key):
            tutto = not a.get('activatable', True)
            motivo = report.motivo_esclusione(a)
            for t in a.get('variants_excluded') or report.all_texts(a):
                righe.append((a.get('cpu'), a.get('number'), a.get('instance'), t,
                              'allarme intero' if tutto else 'solo questa variante', motivo, report.dove(a)))
        self.t_ng.riempi(righe)
        self.t_ris.riempi([(a.get('cpu'), a.get('number'), a.get('instance'), report.all_texts(a)[0])
                           for a in sorted(r.riserve, key=key)])
        self._riempi_confronto()
        self.nb.tab(self.tab_ng, text='Non generati (%d)' % len(r.non_generati))
        self.nb.tab(self.tab_ris, text='Riserve (%d)' % len(r.riserve))
        self.mostra_domande()
        self.mostra_componenti()

    # ------------------------------------------------------------------------------------------ confronto
    def _base_percorso(self):
        """File con cui confrontare: quello scelto a mano (se esiste ancora) oppure la penultima estrazione."""
        if self.base_scelta and self.base_scelta[0] == self.zap and os.path.isfile(self.base_scelta[1]):
            return self.base_scelta[1]
        self.base_scelta = None
        return report.estrazione_precedente(self.zap, self.estrazione_corrente)

    def _calcola_confronto(self):
        self.confronto = None
        try:
            base = self._base_percorso()
            if base and self.ris:
                import json
                with open(base, encoding='utf-8') as fh:
                    self.confronto = report.confronta(report.Risultato(json.load(fh)), self.ris)
                self.confronto['base'] = self._descrivi_base(base)
        except Exception:
            traceback.print_exc()
        self._aggiorna_selettore()

    def _descrivi_base(self, percorso):
        for r in report.elenco_riferimenti(self.zap):
            if r['percorso'] == percorso:
                return 'riferimento «%s» (%s)' % (r['nome'], r['data'])
        if self.base_scelta is None:
            return 'penultima estrazione (%s)' % report._data_da_nome(os.path.basename(percorso))
        return 'estrazione del %s' % report._data_da_nome(os.path.basename(percorso))

    def _opzioni_base(self):
        """[(etichetta, percorso o None)]: penultima (automatico), riferimenti, altre estrazioni."""
        prec = report.estrazione_precedente(self.zap, self.estrazione_corrente)
        ops = [('Penultima estrazione (automatico)' + (' · %s' % report._data_da_nome(os.path.basename(prec)) if prec
                                                       else ' · nessuna'), None)]
        for r in report.elenco_riferimenti(self.zap):
            ops.append(('\u2605 %s · %s' % (r['nome'], r['data']), r['percorso']))
        for e in report.elenco_estrazioni(self.zap):
            if e['percorso'] not in (self.estrazione_corrente, prec):
                ops.append(('Estrazione del %s' % e['data'], e['percorso']))
        return ops

    def _aggiorna_selettore(self):
        if not self.zap:
            return
        self._ops_base = self._opzioni_base()
        self.cb_base.config(values=[o[0] for o in self._ops_base])
        sel = 0
        if self.base_scelta:
            for i, (_, p) in enumerate(self._ops_base):
                if p == self.base_scelta[1]:
                    sel = i
        self.cb_base.current(sel)

    def _cambia_base(self):
        i = self.cb_base.current()
        if i < 0:
            return
        p = self._ops_base[i][1]
        self.base_scelta = (self.zap, p) if p else None
        self._calcola_confronto()
        self._riempi_confronto()

    def _riempi_confronto(self):
        righe = []
        if self.confronto:
            c = self.confronto
            righe += [('nuovo', a.get('cpu'), a.get('number'), a.get('instance'), '', '', ' / '.join(report.all_texts(a)))
                      for a in c['nuovi']]
            righe += [('tolto', a.get('cpu'), a.get('number'), a.get('instance'), '', ' / '.join(report.all_texts(a)), '')
                      for a in c['tolti']]
            righe += [('cambiato', n.get('cpu'), n.get('number'), n.get('instance'),
                       report.diff_testi(report.all_texts(o), report.all_texts(n)).replace('\n', '   '),
                       ' / '.join(report.all_texts(o)), ' / '.join(report.all_texts(n)))
                      for o, n in c['cambiati']]
        self.t_cf.riempi(righe)
        self.nb.tab(self.tab_cf, text='Confronto (%d)' % len(righe) if self.confronto else 'Confronto')

    def _chiedi_riferimento(self, sorgente):
        """Finestra per dare nome e nota a un riferimento; salva la copia di `sorgente`."""
        w = tk.Toplevel(self)
        w.title('Salva come riferimento')
        w.transient(self)
        w.resizable(False, False)
        fr = ttk.Frame(w, padding=10)
        fr.pack(fill='both', expand=True)
        ttk.Label(fr, text='Nome (es. Collaudo FAT):').grid(row=0, column=0, sticky='w')
        nome = tk.StringVar()
        e1 = ttk.Entry(fr, textvariable=nome, width=50)
        e1.grid(row=1, column=0, pady=(0, 6))
        ttk.Label(fr, text='Nota (facoltativa):').grid(row=2, column=0, sticky='w')
        nota = tk.StringVar()
        ttk.Entry(fr, textvariable=nota, width=50).grid(row=3, column=0, pady=(0, 8))
        ok = []

        def conferma():
            if not nome.get().strip():
                messagebox.showinfo(TITOLO, 'Dai un nome al riferimento.', parent=w)
                return
            ok.append(1)
            w.destroy()
        bt = ttk.Frame(fr)
        bt.grid(row=4, column=0, sticky='e')
        ttk.Button(bt, text='Salva', command=conferma).pack(side='left', padx=4)
        ttk.Button(bt, text='Annulla', command=w.destroy).pack(side='left')
        e1.focus_set()
        w.bind('<Return>', lambda e: conferma())
        w.grab_set()
        self.wait_window(w)
        if not ok:
            return None
        try:
            return report.salva_riferimento(self.zap, sorgente, nome.get(), nota.get())
        except Exception as ex:
            messagebox.showerror(TITOLO, 'Non è stato possibile salvare il riferimento.\n\n%s' % ex)
            return None

    def salva_come_riferimento(self):
        if self.estrazione_corrente and self._chiedi_riferimento(self.estrazione_corrente):
            self._aggiorna_selettore()

    def gestisci_versioni(self):
        """Elenco di riferimenti ed estrazioni salvate del progetto: eliminare o promuovere a riferimento."""
        w = tk.Toplevel(self)
        w.title('Versioni del progetto')
        w.geometry('820x420')
        w.transient(self)
        ttk.Label(w, text='Riferimenti (★) ed estrazioni salvate di questo progetto. Il confronto automatico usa la '
                          'penultima estrazione; i riferimenti restano finché non li elimini.',
                  wraplength=780, padding=8).pack(fill='x')
        fr = ttk.Frame(w, padding=(8, 0))
        fr.pack(fill='both', expand=True)
        tv = ttk.Treeview(fr, columns=('Tipo', 'Nome / data', 'Nota', 'Dimensione'), show='headings',
                          selectmode='extended')
        for c, wd in (('Tipo', 90), ('Nome / data', 300), ('Nota', 300), ('Dimensione', 80)):
            tv.heading(c, text=c)
            tv.column(c, width=wd, anchor='w')
        ys = ttk.Scrollbar(fr, orient='vertical', command=tv.yview)
        tv.configure(yscrollcommand=ys.set)
        tv.pack(side='left', fill='both', expand=True)
        ys.pack(side='left', fill='y')
        voci = {}

        def riempi():
            tv.delete(*tv.get_children())
            voci.clear()
            for r in report.elenco_riferimenti(self.zap):
                iid = tv.insert('', 'end', values=('\u2605 Riferimento', '%s · %s' % (r['nome'], r['data']), r['nota'],
                                                   '%.1f MB' % (r['dimensione'] / 1048576.0)))
                voci[iid] = ('rif', r['percorso'])
            for e in report.elenco_estrazioni(self.zap):
                corr = e['percorso'] == self.estrazione_corrente
                iid = tv.insert('', 'end', values=('Estrazione', e['data'] + (' (corrente)' if corr else ''), '',
                                                   '%.1f MB' % (e['dimensione'] / 1048576.0)))
                voci[iid] = ('est', e['percorso'])

        def selezionate():
            return [voci[i] for i in tv.selection() if i in voci]

        def elimina():
            sel = selezionate()
            if not sel:
                return
            sel2 = [v for v in sel if v[1] != self.estrazione_corrente]
            if len(sel2) < len(sel):
                messagebox.showinfo(TITOLO, 'L\'estrazione corrente non si può eliminare (serve per il confronto).',
                                    parent=w)
            if not sel2 or not messagebox.askyesno(
                    TITOLO, 'Eliminare %d versione/i? L\'operazione non si può annullare.' % len(sel2), parent=w):
                return
            report.elimina_versioni(self.zap, [v[1] for v in sel2])
            riempi()
            self._calcola_confronto()
            self._riempi_confronto()

        def promuovi():
            sel = [v for v in selezionate() if v[0] == 'est']
            if len(sel) != 1:
                messagebox.showinfo(TITOLO, 'Seleziona una sola estrazione da segnare come riferimento.', parent=w)
                return
            if self._chiedi_riferimento(sel[0][1]):
                riempi()
                self._aggiorna_selettore()
        bt = ttk.Frame(w, padding=8)
        bt.pack(fill='x')
        ttk.Button(bt, text='Segna come riferimento…', command=promuovi).pack(side='left')
        ttk.Button(bt, text='Elimina selezionate', command=elimina).pack(side='left', padx=6)
        ttk.Button(bt, text='Chiudi', command=w.destroy).pack(side='right')
        riempi()

    def lingue(self):
        return [l for l, v in self.lingue_var.items() if v.get()]

    def mostra_allarmi(self):
        if not self.ris:
            return
        q = self.cerca.get().strip().lower()
        righe, extra = [], []
        for a in sorted(self.ris.documentati, key=lambda a: (a.get('cpu') or '', a.get('number') or 0)):
            if self.cpu.get() not in ('Tutte', a.get('cpu')):
                continue
            if self.classe.get() not in ('Tutte', a.get('class_name')):
                continue
            for t in report.all_texts(a):
                riga = (a.get('cpu'), a.get('number'), a.get('class_name'), t, a.get('instance'), report.dove(a))
                if q and q not in ' '.join(str(x) for x in riga).lower():
                    continue
                righe.append(riga)
                extra.append(dict(prio=a.get('priority') or 0))
        self.t_all.riempi(righe, extra=extra)
        n_id, n_al = report.conta(self.ris.documentati)
        self.lbl_n.config(text='%d messaggi' % len(righe))
        self.nb.tab(self.tab_all, text='Allarmi (%d ID · %d allarmi)' % (n_id, n_al))

    def mostra_controlli(self):
        if not self.ris:
            return
        self.ctr = [c for c in self.ris.controlli(self.verificati)
                    if (self.mostra_ver.get() or not c['verificato']) and c['codice'] not in self.nascosti]
        self.t_ctr.riempi([(report.GRAVITA[c['gravita']], c['categoria'], c['cpu'], c['numero'], c['istanza'],
                            c['avviso'], 'sì' if c['verificato'] else '', c['nota'], c['dove']) for c in self.ctr],
                          tags=['ok' if c['verificato'] else 'g%d' % c['gravita'] for c in self.ctr],
                          extra=[dict(grav=c['gravita']) for c in self.ctr])
        tutti = [c for c in self.ris.controlli(self.verificati) if c['codice'] not in self.nascosti]
        aperti = sum(1 for c in tutti if not c['verificato'])
        self.lbl_ctr.config(text='%d avvisi, %d da verificare%s' % (len(tutti), aperti,
                            (' (%d tipi nascosti)' % len(self.nascosti)) if self.nascosti else ''))
        self.btn_tipi.config(text='Tipi di avviso…' + (' *' if self.nascosti else ''))
        self.nb.tab(self.tab_ctr, text='Controlli (%d)' % aperti)

    def scegli_tipi(self):
        """finestra per attivare/disattivare le categorie di avvisi mostrate nei Controlli"""
        if not self.ris:
            return
        conta = {}
        for c in self.ris.controlli(self.verificati):
            conta[c['codice']] = conta.get(c['codice'], 0) + 1
        conta['traduzioni'] = sum(len(v) for v in self.ris.traduzioni().values())
        w = tk.Toplevel(self)
        w.title('Tipi di avviso')
        w.transient(self)
        vars_ = {}
        for cod, desc, grav, _f in report.CATEGORIES:
            v = tk.BooleanVar(value=cod not in self.nascosti)
            vars_[cod] = v
            ttk.Checkbutton(w, text='%s  (%d)' % (desc, conta.get(cod, 0)), variable=v).pack(anchor='w', padx=12, pady=1)

        def applica():
            self.nascosti = {cod for cod, v in vars_.items() if not v.get()}
            w.destroy()
            self.mostra_controlli()
            self.mostra_traduzioni()

        def tutti(si):
            for v in vars_.values():
                v.set(si)
        bt = ttk.Frame(w)
        bt.pack(fill='x', padx=12, pady=8)
        ttk.Button(bt, text='Tutti', command=lambda: tutti(True)).pack(side='left')
        ttk.Button(bt, text='Nessuno', command=lambda: tutti(False)).pack(side='left', padx=4)
        ttk.Button(bt, text='Applica', command=applica).pack(side='right')

    def mostra_testi(self):
        """scheda Testi: testo base e traduzione nella lingua scelta (una riga per variante ON/OFF)"""
        if not self.ris:
            return
        lin = self.txt_lingua.get()
        filtro = self.txt_filtro.get()
        q = self.txt_cerca.get().strip().lower()
        righe, tags = [], []
        for a in sorted(self.ris.documentati, key=lambda a: (a.get('cpu') or '', a.get('number') or 0)):
            vs = a.get('variants') or [dict(text=a.get('text') or '', texts_by_language=a.get('texts_by_language') or {})]
            for v in vs:
                base = v.get('text') or ''
                tr = (v.get('texts_by_language') or {}).get(lin)
                if tr is None:
                    stato, mostra = 'manca', '(mancante)'
                elif tr.strip() == base.strip() and any(ch.isalpha() for ch in base):
                    stato, mostra = 'uguale', tr
                else:
                    stato, mostra = '', tr
                if filtro == FILTRI_TESTI[1] and not stato:
                    continue
                if filtro == FILTRI_TESTI[2] and stato != 'manca':
                    continue
                riga = (a.get('cpu'), a.get('number'), a.get('instance'), base, mostra)
                if q and q not in ' '.join(str(x) for x in riga).lower():
                    continue
                righe.append(riga)
                tags.append(stato)
        self.t_txt.riempi(righe, tags=tags)
        self.lbl_txt.config(text='%d testi' % len(righe))

    def mostra_traduzioni(self):
        if not self.ris:
            return
        tr = {} if 'traduzioni' in self.nascosti else self.ris.traduzioni()
        righe = []
        for l in self.lingue():
            for a in sorted(tr.get(l, []), key=lambda a: (a.get('cpu') or '', a.get('number') or 0)):
                righe.append((l, a.get('cpu'), a.get('number'), a.get('instance'), report.all_texts(a)[0]))
        self.t_tr.riempi(righe)
        self.nb.tab(self.tab_tr, text='Traduzioni mancanti (%d)' % len(righe))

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

    def mostra_componenti(self):
        if not self.ris:
            return
        q = self.cerca_comp.get().strip().lower()
        comp = self.ris.componenti()
        righe = []
        for r in sorted(comp, key=report._chiave_rif):
            if q and q not in r.lower():
                continue
            for a, t in sorted(comp[r], key=lambda x: (x[0].get('cpu') or '', x[0].get('number') or 0)):
                righe.append((r, a.get('cpu'), a.get('number'), t, a.get('instance'), report.dove(a)))
        self.t_comp.riempi(righe)
        self.nb.tab(self.tab_comp, text='Componenti (%d)' % len(comp))

    def mostra_domande(self):
        if not self.ris:
            return
        if (self.regole_unite or {}).get('generali', {}).get('blocchi_sconosciuti') == 'generico':
            self.domande = []
        else:
            self.domande = [q for q in self.ris.data.get('domande') or []
                            if not regole.regola_per(self.regole_unite or {}, q['blocco'])]
        self.t_dom.riempi([(q['blocco'], '; '.join(q['motivi']), len(q['allarmi']),
                            ', '.join('%s %s' % (x.get('numero'), (x.get('istanza') or '').split('\\')[-1])
                                      for x in q['allarmi'][:4]))
                           for q in self.domande])
        self.ambigui = list(self.ris.data.get('scelte') or [])
        self.t_amb.riempi([(q['blocco'], q['variabile'], '; '.join(q['alternative']), len(q['allarmi']),
                            ', '.join('%s %s' % (x.get('numero'), (x.get('istanza') or '').split('\\')[-1])
                                      for x in q['allarmi'][:3]))
                           for q in self.ambigui])
        n_ = len(self.domande) + len(self.ambigui)
        self.nb.tab(self.tab_dom, text='Domande (%d)' % n_ if n_ else 'Domande')

    def _amb_sel(self):
        sel = self.t_amb.tv.selection()
        if sel:
            q = self.ambigui[int(sel[0])]
            self.cb_amb['values'] = q['alternative']
            self.amb_scelta.set(q['alternative'][0])

    def scegli_assegnazione(self):
        sel = self.t_amb.tv.selection()
        if not sel or not self.amb_scelta.get():
            messagebox.showinfo(TITOLO, 'Seleziona una riga e l\'assegnazione che vale.')
            return
        path = self.file_regole[0] if self.amb_dove.get() == 'azienda' else self.file_regole[1]
        try:
            for iid in sel:
                q = self.ambigui[int(iid)]
                regole.aggiungi_scelta(path, q['blocco'], q['variabile'], self.amb_scelta.get())
        except OSError as e:
            messagebox.showerror(TITOLO, 'Non riesco a scrivere il file delle regole:\n%s' % e)
            return
        self.regole_unite, self.file_regole, self.errori_regole = carica_regole(self.zap)
        self._mostra_regole()
        if messagebox.askyesno(TITOLO, 'Regola salvata in %s.\nRileggo il progetto per applicarla?' % path):
            self.riestrai()

    def rispondi(self):
        sel = self.t_dom.tv.selection()
        if not sel:
            messagebox.showinfo(TITOLO, 'Seleziona prima uno o più blocchi nella tabella.')
            return
        path = self.file_regole[0] if self.dom_dove.get() == 'azienda' else self.file_regole[1]
        try:
            for iid in sel:
                q = self.domande[int(iid)]
                regole.aggiungi(path, q['blocco'], self.dom_ruolo.get(), self.dom_nota.get().strip())
        except OSError as e:
            messagebox.showerror(TITOLO, 'Non riesco a scrivere il file delle regole:\n%s' % e)
            return
        self.dom_nota.set('')
        self.regole_unite, self.file_regole, self.errori_regole = carica_regole(self.zap)
        self._mostra_regole()
        self.mostra_domande()
        if messagebox.askyesno(TITOLO, 'Regola salvata in %s.\nRileggo il progetto per applicarla?' % path):
            self.riestrai()

    def finestra_regole(self):
        w = tk.Toplevel(self)
        w.title('Regole')
        w.transient(self)
        fr = ttk.Frame(w, padding=12)
        fr.pack(fill='both', expand=True)
        az = regole.crea_aziendale_se_manca() or regole.percorso_aziendale()
        ttk.Label(fr, text='Regole aziendali (valgono per tutti i progetti):', font=('', 9, 'bold')).grid(
            row=0, column=0, sticky='w')
        ttk.Label(fr, text=regole.descrizione(az)).grid(row=1, column=0, sticky='w')
        ttk.Button(fr, text='Apri', command=lambda: self._apri_file(az)).grid(row=1, column=1, padx=6)
        r = 2
        if self.zap:
            pr = regole.percorso_progetto(self.zap)
            ttk.Label(fr, text='Regole del progetto %s (valgono prima di quelle aziendali):'
                      % regole.nome_progetto(self.zap), font=('', 9, 'bold')).grid(row=2, column=0, sticky='w', pady=(10, 0))
            ttk.Label(fr, text=regole.descrizione(pr)).grid(row=3, column=0, sticky='w')
            ttk.Button(fr, text='Apri', command=lambda: self._apri_file(pr, nuovo=True)).grid(row=3, column=1, padx=6)
            ttk.Label(fr, text='Cartella del progetto: %s' % regole.cartella_progetto(self.zap)).grid(
                row=4, column=0, sticky='w', pady=(10, 0))
            ttk.Button(fr, text='Scegli altra…', command=lambda: self._scegli_cartella(w)).grid(row=4, column=1, padx=6, pady=(10, 0))
            r = 5
        if self.errori_regole:
            ttk.Label(fr, text='Errori:', foreground='#B00').grid(row=r, column=0, sticky='w', pady=(10, 0))
            ttk.Label(fr, text='\n'.join(self.errori_regole[:20]), foreground='#B00', justify='left').grid(
                row=r + 1, column=0, columnspan=2, sticky='w')
            r += 2
        ttk.Label(fr, text='Dopo aver modificato un file, premi "Rileggi il progetto" per applicare le regole.',
                  foreground='#555').grid(row=r, column=0, columnspan=2, sticky='w', pady=(12, 0))
        ttk.Button(fr, text='Chiudi', command=w.destroy).grid(row=r + 1, column=1, sticky='e', pady=(8, 0))

    def _apri_file(self, path, nuovo=False):
        if not os.path.exists(path) and nuovo:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w', encoding='utf-8') as f:
                f.write('# Regole di questo progetto: valgono prima di quelle aziendali (%s).\n'
                        '# Stesso formato del file aziendale. Esempio:\n'
                        '#   - nome: [Chiller]\n#     ruolo: generico\n#     nota: qui il chiller non ha ritorni\n'
                        'generali: {}\nblocchi: []\n' % regole.NOME_AZIENDALE)
        if sys.platform == 'win32':
            os.startfile(path)
        else:
            messagebox.showinfo(TITOLO, path)

    def _scegli_cartella(self, w):
        d = filedialog.askdirectory(title='Cartella del progetto (regole, spunte, storico)', parent=w)
        if d:
            regole.scegli_cartella_progetto(self.zap, d)
            w.destroy()
            self.finestra_regole()

    def parola_corretta(self):
        sel = [self.ctr[int(i)] for i in self.t_ctr.tv.selection()]
        parole = sorted({c['parola'] for c in sel if c.get('parola')})
        if not parole:
            messagebox.showinfo(TITOLO, 'Seleziona una o più righe "Possibile errore di battitura": la parola viene '
                                        'aggiunta al dizionario aziendale e non verrà più segnalata.')
            return
        path = regole.percorso_parole_aziendali()
        try:
            for p_ in parole:
                regole.aggiungi_parola(path, p_)
        except OSError as e:
            messagebox.showerror(TITOLO, 'Non riesco a scrivere il dizionario:\n%s' % e)
            return
        self.parole |= {p_.lower() for p_ in parole}
        self.ris = report.Risultato(self.ris.data, self.zap, self.parole)
        self.mostra_controlli()
        self.stato.config(text='Aggiunte al dizionario (%s): %s' % (path, ', '.join(parole)))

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
                                 self.confronto, progetto=os.path.basename(self.zap), file_regole=self.file_regole,
                                 ordine=self.t_all.ordine_di)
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
