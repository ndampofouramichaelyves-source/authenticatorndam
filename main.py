"""Application Android (Kivy) : simulateur d'authentificateur.

L'écran permet de :
  - choisir l'algorithme (RSA, ElGamal ou sac à dos) et un nom de compte ;
  - « enrôler » le compte : génération des clés, réception du secret chiffré ;
  - voir le code TOTP à 6 chiffres qui change toutes les 30 secondes ;
  - saisir un code et le faire vérifier par le serveur simulé.

Lancement sur ordinateur : python main.py   (après pip install kivy)
"""
import threading
import time

from kivy.app import App
from kivy.clock import Clock
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.progressbar import ProgressBar
from kivy.uix.spinner import Spinner
from kivy.uix.textinput import TextInput

from crypto_algos import ALGOS
from totp_core import STEP, Device, Server


class AuthApp(App):
    """Classe principale : Kivy appelle build() au démarrage."""

    title = "Authentificateur"

    def build(self):
        """Construit l'interface (widgets empilés verticalement)."""
        self.server = Server()           # serveur simulé (dans l'appli)
        self.device = None               # créé lors de l'enrôlement
        self.current_user = None

        racine = BoxLayout(orientation="vertical", padding=16, spacing=10)

        # Liste déroulante : choix de l'algorithme.
        self.algo = Spinner(text="RSA", values=list(ALGOS),
                            size_hint_y=None, height=48)
        # Champ du nom de compte.
        self.user = TextInput(text="alice", multiline=False,
                              size_hint_y=None, height=48)
        # Bouton d'enrôlement -> appelle self.enroll.
        self.btn = Button(text="Enroler (generer cles + secret)",
                          size_hint_y=None, height=56,
                          on_release=self.enroll)
        # Code TOTP affiché en grand.
        self.code = Label(text="------", font_size="56sp")
        # Barre de progression : temps écoulé dans la fenêtre de 30 s.
        self.bar = ProgressBar(max=STEP, size_hint_y=None, height=12)
        # Champ de saisie du code à vérifier (chiffres uniquement).
        self.entry = TextInput(hint_text="Code a verifier", multiline=False,
                               input_filter="int",
                               size_hint_y=None, height=48)
        # Bouton de vérification -> appelle self.check.
        self.verify = Button(text="Verifier aupres du serveur",
                             size_hint_y=None, height=56,
                             on_release=self.check)
        # Zone de messages (état, erreurs, résultat).
        self.status = Label(text="Choisissez un algorithme puis enrolez.",
                            halign="center")
        self.status.bind(
            size=lambda w, s: setattr(w, "text_size", s))   # retour à la ligne

        for widget in (self.algo, self.user, self.btn, self.code, self.bar,
                       self.entry, self.verify, self.status):
            racine.add_widget(widget)

        # Met à jour le code et la barre toutes les 0,5 seconde.
        Clock.schedule_interval(self.tick, 0.5)
        return racine

    def enroll(self, *_):
        """Clic sur « Enroler » : lance l'enrôlement dans un fil séparé.

        La génération des clés peut durer plusieurs secondes sur téléphone ;
        sans fil séparé, l'écran serait figé pendant ce temps.
        """
        self.status.text = "Generation des cles..."
        threading.Thread(target=self._enroll, daemon=True).start()

    def _enroll(self):
        """Travail réel de l'enrôlement (exécuté dans le fil séparé)."""
        algo = self.algo.text
        user = self.user.text.strip() or "alice"
        debut = time.perf_counter()
        appareil = Device(algo)                          # 1. clés générées
        chiffre = self.server.enroll(user, algo,
                                     appareil.public())  # 2. secret chiffré
        appareil.receive_secret(chiffre)                 # 3. déchiffrement
        duree = time.perf_counter() - debut
        self.device, self.current_user = appareil, user
        message = (f"{algo} : enrolement OK en {duree * 1000:.0f} ms.\n"
                   f"Secret (base32) : {appareil.seed_b32()}")
        # Kivy interdit de modifier l'écran depuis un autre fil :
        # on demande au fil principal d'afficher le message.
        Clock.schedule_once(lambda _dt: setattr(self.status, "text", message))

    def tick(self, *_):
        """Appelée toutes les 0,5 s : rafraîchit le code et la barre."""
        if self.device:
            self.code.text = self.device.code()
            self.bar.value = time.time() % STEP

    def check(self, *_):
        """Clic sur « Verifier » : le serveur contrôle le code saisi."""
        if not self.device:
            self.status.text = "Enrolez d'abord un compte."
            return
        valide = self.server.verify(self.current_user, self.entry.text)
        if valide:
            self.status.text = "Authentification REUSSIE"
        else:
            self.status.text = "Code INVALIDE"


if __name__ == "__main__":
    AuthApp().run()
