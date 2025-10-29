# 🚀 DnsCacheInspector


**WinToolsSuite – Security Tools for Network & Pentest**
Developed by Ayi NEDJIMI Consultants
https://www.ayinedjimi-consultants.fr
© 2025 – Cybersecurity Research & Training

---

## 📋 Description

**DnsCacheInspector** compare les résolutions DNS locales (via cache) avec des résolutions autoritaires (bypass cache via serveurs publics comme 8.8.8.8). Permet de détecter des détournements DNS (DNS hijacking, cache poisoning) en identifiant les incohérences.

### Fonctionnalités principales

- **Résolution cache local** : interroge le résolveur Windows standard
- **Résolution autoritaire** : bypass cache via Google DNS (8.8.8.8)
- **Comparaison** : détecte incohérences entre les deux résultats
- **Alertes** : signale domaines suspects
- **Export CSV** : sauvegarde résultats d'audit
- **Logging** : historique vérifications

- --


## 📌 Prérequis

- Windows 10 / Windows Server 2016+ (x64)
- Visual Studio 2017+ avec outils C++
- Accès réseau Internet pour requêtes DNS autoritaires

- --


# 🚀 Vider cache DNS

# 🚀 Restaurer hosts file

## Compilation

```bat
cd WinToolsSuite\DnsCacheInspector
go.bat
```

- --


## 🚀 Utilisation

1. **Lancer** : `DnsCacheInspector.exe`
2. **Entrer domaine** : saisir nom de domaine (ex: www.example.com)
3. **Vérifier** : cliquer "Vérifier"
4. **Analyser résultats** : vérifier colonne Statut
5. **Exporter** : bouton "Exporter CSV"

### Interface

- **Champ Domaine** : saisie nom de domaine à vérifier
- **Bouton Vérifier** : lance comparaison DNS
- **ListView colonnes** :
  - Domaine
  - IP Cache local : résolution via cache Windows
  - IP Autoritaire : résolution via DNS public (8.8.8.8)
  - Statut : ✓ OK / ⚠ Erreur / ✗ ALERTE
  - Notes : détails/recommandations

- --


## Interprétation Résultats

### ✓ OK - Cohérent
Les IPs correspondent → pas de détournement détecté

### ⚠ Erreur
Échec résolution (domaine invalide, réseau, etc.)

### ✗ ALERTE - Incohérence
**IPs différentes** → possible :
- **DNS hijacking** : attaque MITM redirigeant trafic
- **Cache poisoning** : cache DNS local empoisonné
- **Configuration légitime** : CDN, load balancing (vérifier contexte)

- --


## 🚀 Cas d'Usage

### Détection Malware DNS
Certains malwares modifient hosts file ou DNS cache pour rediriger vers serveurs malveillants.

### Audit Réseau Entreprise
Vérifier que serveurs DNS internes ne sont pas compromis.

### Incident Response
Lors d'investigations, vérifier si DNS a été manipulé.

- --


## Environnement LAB-CONTROLLED

### Simuler hijacking DNS

**Méthode 1 : Modifier fichier hosts**

1. Éditer `C:\Windows\System32\drivers\etc\hosts` (admin requis)
2. Ajouter ligne : `192.168.1.100 www.example.com`
3. Lancer DnsCacheInspector
4. Vérifier `www.example.com` → devrait montrer ALERTE

**Méthode 2 : Modifier DNS server**

1. Configurer DNS local malveillant (BIND, dnsmasq)
2. Modifier adaptateur réseau pour pointer vers ce DNS
3. Résolutions locales seront détournées
4. DnsCacheInspector détectera incohérence

**Nettoyage** :
```powershell
ipconfig /flushdns

notepad C:\Windows\System32\drivers\etc\hosts
```

- --


## Logs

Fichier : `%TEMP%\WinTools_DnsCacheInspector_log.txt`

Contient :
- Horodatages vérifications
- Alertes détectées
- Exports CSV

- --


## Limitations

- **Un domaine à la fois** : pas de scan batch (TODO)
- **IPv4 uniquement** : pas de support IPv6/AAAA (TODO)
- **DNS public fixe** : utilise 8.8.8.8 (TODO: configurable)
- **CDN/Load Balancers** : peuvent causer faux positifs légitimes

- --


## 🔒 Sécurité & Éthique

⚠️ **Vérifier uniquement domaines légitimes**

- Usage audit interne autorisé
- Ne pas scanner domaines tiers sans raison
- Respecter politiques réseau

- --


## Support

**Ayi NEDJIMI Consultants**
https://www.ayinedjimi-consultants.fr

- --


## 📄 Licence

MIT License - Voir `LICENSE.txt`


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>