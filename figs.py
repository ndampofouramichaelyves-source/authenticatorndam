"""Trace la figure de performances de l'article (figures/perf.pdf).

Nécessite : pip install matplotlib, et d'avoir lancé benchmark.py avant.
"""
import json
import os

import matplotlib
matplotlib.use("Agg")                    # pas de fenêtre, écriture en fichier
import matplotlib.pyplot as plt          # noqa: E402

DOSSIER = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(DOSSIER, "figures", "bench.json")) as f:
    r = json.load(f)

fig, ax = plt.subplots(1, 2, figsize=(7.5, 3))
SERIES = (("RSA", ["RSA-512", "RSA-1024", "RSA-2048"]),
          ("ElGamal", ["ElGamal-192", "ElGamal-256", "ElGamal-384"]))
for nom, cles in SERIES:
    x = [int(k.split("-")[1]) for k in cles]
    ax[0].plot(x, [r[k]["dec"] for k in cles], "o-",
               label=nom + " (déchiffrement)")
    ax[0].plot(x, [r[k]["enc"] for k in cles], "s--",
               label=nom + " (chiffrement)")
    ax[1].plot(x, [r[k]["keygen"] for k in cles], "o-", label=nom)

ax[0].set_yscale("log")
ax[0].set_xlabel("taille du module (bits)")
ax[0].set_ylabel("temps (ms)")
ax[0].legend(fontsize=6)
ax[0].grid(alpha=.3)
ax[1].set_yscale("log")
ax[1].set_xlabel("taille du module (bits)")
ax[1].set_ylabel("génération des clés (s)")
ax[1].legend(fontsize=7)
ax[1].grid(alpha=.3)
plt.tight_layout()
plt.savefig(os.path.join(DOSSIER, "figures", "perf.pdf"))
