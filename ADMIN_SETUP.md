# Configuration de l’espace Admin

Les visiteurs ne peuvent pas créer un compte Admin depuis le site. Les comptes Admin sont créés ou réinitialisés uniquement depuis le terminal de l’ordinateur qui héberge CarRent.

## Première mise en place (Windows)

Double-clique sur `creer_compte_admin.bat` dans le dossier du projet. Entre l’adresse e-mail, le nom à afficher et un mot de passe d’au moins 12 caractères. Le mot de passe n’apparaît pas pendant la saisie. Ce fichier sert uniquement à créer le premier compte; les visiteurs n’ont aucun formulaire d’inscription Admin.

Pour ouvrir le site ensuite, double-clique sur `demarrer_carrent.bat`. Il lance le serveur et ouvre ton navigateur. Garde la fenêtre noire ouverte pendant l’utilisation du site; tu peux la fermer pour arrêter le serveur. L’espace Admin est sur le bouton **Espace Admin** de la page d’accueil.

Les mêmes actions sont disponibles dans PowerShell si tu préfères :

```powershell
python AutoRent_tout_en_un.py create-admin
python AutoRent_tout_en_un.py --open
```

Le site doit passer par `server.py` pour que la connexion Admin fonctionne. Ouvrir les fichiers HTML directement ne démarre pas le serveur.

## Réinitialiser le mot de passe d’un Admin

Arrête le serveur, ouvre PowerShell dans le dossier du projet et exécute cette commande avec l’adresse du compte :

```powershell
python AutoRent_tout_en_un.py reset-admin-password admin@example.com
```

Le changement révoque les sessions Admin déjà ouvertes. Redémarre ensuite le serveur avec `python server.py`.

Les comptes et leurs mots de passe hachés sont enregistrés dans `admin-data/admin.sqlite3`, un dossier exclu du dépôt Git. Les inscriptions clients, les voitures du catalogue et les réservations validées/en attente utilisent la même base. Le serveur local écoute uniquement sur `127.0.0.1`.

Après une inscription client et une demande de réservation, l’Admin les retrouve dans son tableau de bord. Le bouton **Valider** confirme la réservation; le client voit son statut dans **Mes réservations**. Les demandes ou réservations qui chevauchent une voiture déjà prise sont refusées.
