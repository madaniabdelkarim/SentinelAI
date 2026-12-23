# SentinelAI — Guide utilisateur (français)

Ce guide explique, pas à pas et en français simple, comment installer et utiliser SentinelAI. Il s'adresse à un débutant. Le vocabulaire technique anglais (log, alert, incident, etc.) est conservé car c'est celui du métier.

> **Important :** SentinelAI est un projet **pédagogique**. Ce n'est pas un SIEM de production certifié. Les données de démonstration sont **synthétiques** (fabriquées). Les résultats ne prouvent pas qu'une attaque a réellement eu lieu : ce sont des pistes à vérifier.

---

## 1. C'est quoi, SentinelAI ?

Imagine un centre de sécurité informatique (un **SOC**, Security Operations Center). Des analystes y surveillent des journaux d'événements (**logs**) : connexions, exécutions de commandes, trafic réseau… Ils cherchent des comportements suspects.

SentinelAI automatise une partie de ce travail :
1. Il **importe** des logs (fichiers JSON ou CSV).
2. Il **détecte** des activités suspectes grâce à des règles explicables.
3. Il **cartographie** chaque alerte sur le référentiel **MITRE ATT&CK** (un catalogue de techniques d'attaque).
4. Il permet de **gérer des incidents** (ouvrir, enquêter, contenir, clôturer).
5. Il utilise une **IA (Qwen)** pour expliquer les preuves — mais sépare toujours les faits vérifiés des hypothèses.
6. Il **exporte** des rapports.

## 2. Installer (Windows PowerShell)

Ouvre **PowerShell**, puis :

```powershell
git clone https://github.com/madaniabdelkarim/SentinelAI.git
cd SentinelAI
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Ton navigateur s'ouvre sur `http://localhost:8501`.

- `python -m venv .venv` crée un environnement virtuel (une bulle isolée pour les dépendances).
- `Activate.ps1` active cette bulle. Si PowerShell bloque le script, exécute d'abord :
  `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`
- On utilise `python -m pip` et `python -m streamlit` (et non `pip`/`streamlit` tout seuls) pour être sûr d'utiliser le bon interpréteur Python.

**L'IA est optionnelle.** Sans clé API, tout fonctionne sauf l'analyse IA (qui est remplacée par une analyse déterministe basée sur les règles). Pour activer l'IA :

```powershell
Copy-Item .env.example .env
# Ouvre .env et remplace QWEN_API_KEY par ta clé
```

## 3. Charger des données de démonstration

1. Dans le menu à gauche, clique sur **Event Explorer**.
2. Va dans l'onglet **Import**.
3. Dans « Sample data (synthetic) », clique sur **Load sample data**.

SentinelAI charge les logs synthétiques, exécute les règles de détection et affiche le nombre d'événements et d'alertes. Ces données contiennent volontairement une chaîne d'attaque (brute-force, PowerShell encodé, connexions suspectes, élévation de privilèges) pour que la démo soit parlante.

Tu peux aussi importer tes propres fichiers JSON/CSV dans l'onglet **Upload logs** (limites : 5 Mo, 20 000 événements). Rien n'est envoyé à l'extérieur sauf si tu utilises explicitement l'IA ou la threat intel externe.

## 4. Lire le tableau de bord (SOC Overview)

La page **SOC Overview** montre :
- des **KPI** (nombre d'événements, d'alertes, alertes critiques/hautes, incidents ouverts, score de risque maximal) ;
- un graphique de **répartition par sévérité** ;
- une **timeline** des événements ;
- les **alertes les plus risquées** et les événements récents.

La sévérité est toujours indiquée par un **label texte + un symbole** (■ CRITICAL, ▲ HIGH, ◆ MEDIUM, ● LOW), jamais par la couleur seule : c'est plus accessible.

## 5. Comprendre une alerte (Detection Center)

Dans **Detection Center**, chaque alerte affiche :
- **Description** : ce qui a été détecté et pourquoi.
- **Supporting evidence** : les preuves réelles (nombre d'échecs, IP, comptes ciblés, horodatages).
- **MITRE ATT&CK mapping** : la ou les techniques associées, avec lien officiel.
- **Confidence** : le niveau de confiance (low/medium/high). Une alerte n'est pas une certitude.
- **Recommended investigation steps** : quoi vérifier ensuite.
- **Referenced events** : les événements exacts qui soutiennent l'alerte.

Depuis une alerte tu peux :
- **Create incident** : créer un incident lié à cette alerte ;
- **AI analysis** : demander une explication à l'IA (une case de consentement précise ce qui sera envoyé) ;
- **Enrich source IP** : interroger la threat intel (fournisseurs hors ligne/mock par défaut ; externe uniquement si activé).

## 6. Gérer un incident (Incident Investigation)

Un **incident** est une alerte (ou un groupe) qu'un analyste prend en charge. Cycle de vie :
`open → investigating → contained → closed`.

Pour chaque incident tu peux :
- changer le **statut**, la **priorité** (p1–p4) et le **propriétaire** (bouton **Apply changes**, avec trace d'audit) ;
- ajouter des **notes** d'analyste ;
- consulter la **timeline** (événements + actions de l'analyste) ;
- lancer une **analyse IA** (avec consentement) ;
- voir l'**historique d'audit** (qui a fait quoi, quand).

## 7. Utiliser l'IA (AI Analyst)

La page **AI Analyst** propose :
- un **résumé d'activité** ;
- l'**analyse d'une alerte** précise ;
- une **question libre** sur les preuves actuelles.

Principes de sécurité :
- l'IA ne reçoit que des **extraits tronqués** des preuves ;
- une **notice de transmission** s'affiche et tu dois cocher une case de consentement ;
- la sortie IA est **étiquetée** comme telle et séparée des faits vérifiés ;
- l'IA **n'invente pas** l'identité ou l'intention d'un attaquant ;
- **aucune action** suggérée par l'IA n'est exécutée automatiquement : tout nécessite une décision humaine.

Sans clé API, une analyse **déterministe** (basée sur les règles) est affichée à la place.

## 8. Exporter (Reports)

La page **Reports** permet :
- de générer un **rapport d'investigation Markdown** (résumé, mapping MITRE, alertes, timeline, notes, audit, section IA clairement séparée) ;
- d'exporter les **alertes** et les **événements** en **CSV**.

## 9. Configurer (Settings)

La page **Settings** permet de régler :
- les **seuils de détection** et fenêtres temporelles ;
- le **modèle IA**, l'URL et le timeout (jamais la clé, qui reste dans `.env`) ;
- la **threat intel** (fournisseurs, opt-in externe) ;
- la **rétention** des données et la **suppression** (purge ou vidage du workspace, avec confirmation).

Les réglages non secrets sont enregistrés dans `config.local.json` (ignoré par git).

## 10. Lancer les tests

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest tests/ -v
python -m ruff check .
python -m mypy
```

## 11. Problèmes fréquents

| Problème | Solution |
|---|---|
| `pip`/`streamlit` non reconnu | Utilise `python -m pip` / `python -m streamlit` |
| PowerShell bloque `Activate.ps1` | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| « AI not configured » | Normal sans clé : mets `QWEN_API_KEY` dans `.env`, ou utilise l'analyse déterministe |
| Aucune alerte | Charge d'abord des données (Event Explorer → Import) |
| Port 8501 occupé | `python -m streamlit run app.py --server.port 8502` |

## 12. Pour aller plus loin

- [`LEARN_SENTINELAI_FR.md`](../LEARN_SENTINELAI_FR.md) : comprendre le code en profondeur (avec questions d'entretien).
- [`DETECTION_ENGINE.md`](DETECTION_ENGINE.md) : le détail des règles.
- [`AI_ANALYST.md`](AI_ANALYST.md) : la conception et la sécurité de l'IA.
- [`ARCHITECTURE.md`](ARCHITECTURE.md) : l'architecture et le schéma de base de données.