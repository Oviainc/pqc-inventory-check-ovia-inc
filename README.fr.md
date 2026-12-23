# Post-Quantum Inventory Check, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le vérificateur d'inventaire post-quantique, construit par OVIA à partir de la veille CVE et du dossier des échéances de décembre 2026 : à partir d'un inventaire fourni par l'opérateur, points de terminaison TLS, certificats, clés d'hôte SSH et clés de signature, il construit le registre d'exposition post-quantique contre lequel un parc migre. Le vérificateur ne se connecte jamais à un point de terminaison et ne lit jamais de matière de clé brute ; les résultats sont des comptes, des catégories et un registre, construits à partir des seuls noms d'algorithmes.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

Décembre 2026 a transformé la migration post-quantique, d'un point de feuille de route, en un registre daté : la publication de transition de la NSA du 2 décembre 2026 a placé les courbes de 256 bits hors du chemin approuvé CNSA 2.0, Cloudflare a avancé l'achèvement post-quantique complet à 2027, et Google a fixé au 15 mars 2027 la fin de l'acceptation des clés d'autorité de certification ECDSA P-256. Le vérificateur a été construit en décembre 2026 pour qu'un parc puisse répondre, à partir de son propre inventaire, quels points de terminaison, certificats et clés portent une exposition de type récolter maintenant, déchiffrer plus tard, lesquels reposent sur une courbe de 256 bits, et quels champs l'inventaire n'a jamais consignés. UNKNOWN ne compte jamais comme un succès.

# Vérification d'inventaire post-quantique

Copyright (c) 2026 OVIA. Tous droits réservés.
Développé et détenu par OVIA. OVIA conserve tous les droits de licence.

Un vérificateur côté inventaire : à partir d'un inventaire fourni par l'opérateur, points de terminaison TLS, certificats, clés d'hôte SSH et clés de signature, l'outil construit le registre d'exposition post-quantique contre lequel un parc migre : état de l'échange de clés par point de terminaison, état de signature par certificat et par clé, exposition aux courbes de 256 bits comptée séparément, et préparation ML-KEM / ML-DSA signalée là où l'inventaire l'indique. L'outil ne se connecte jamais à un point de terminaison et ne lit jamais de matière de clé brute : les résultats sont des comptes, des catégories et un registre, construits à partir des seuls noms d'algorithmes.

## Exécution

```
python3 pqc_inventory_check.py --inventory estate.json
python3 pqc_inventory_check.py --inventory estate.csv --json
```

Codes de sortie : 1 lorsque le pire verdict est HNDL-EXPOSED ou CURVE-256, 0 sinon, 2 en cas d'erreur d'usage ou de lecture.

## Verdicts

- **HNDL-EXPOSED** : échange de clés classique seulement : le trafic peut être récolté maintenant et déchiffré plus tard.
- **CURVE-256** : une courbe de 256 bits (P-256, Brainpool P256r1) sur un certificat, une clé ou une clé d'hôte SSH : hors du chemin approuvé CNSA 2.0, et les clés d'autorité de certification sur P-256 touchent l'échéance Google/Chrome du 15 mars 2027.
- **CLASSICAL-SIG** : signatures RSA, ECDSA P-384/P-521 ou EdDSA : solides aujourd'hui, gouvernées par les échéances de migration.
- **MIGRATING** : échange de clés hybride ou mixte incluant ML-KEM.
- **PQ-READY** : l'inventaire indique des algorithmes post-quantiques.
- **UNKNOWN** : l'inventaire ne consigne pas le champ. UNKNOWN ne compte jamais comme un succès.

## Preuves des échéances

Publication de transition post-quantique de la NSA (2 décembre 2026) : la publication ne nomme aucun algorithme vulnérable ; les courbes de 256 bits se situent hors du chemin approuvé CNSA 2.0 pendant que P-384 et P-521 survivent comme solutions classiques temporaires. Cloudflare a avancé l'achèvement post-quantique complet à 2027. La déclaration conjointe d'Anthropic et d'OpenAI sur la cryptographie place la migration au premier semestre 2027. Google met fin à l'acceptation des clés d'autorité de certification ECDSA P-256 le 15 mars 2027 (publication de Google du 3 décembre 2026 ; un guide secondaire imprimait le 17 mars et la date est corrigée ici à la source). Le registre des passeports (unmitigatedrisk.com) compte 942 certificats sur les listes maîtresses de l'OACI et la liste allemande du 3 décembre, avec 14 codes d'émetteur ne détenant qu'une racine de 256 bits : un passeport émis en 2026 doit encore se vérifier en 2036.

## Limites

La préparation est jugée uniquement à partir de ce que l'inventaire indique ; le vérificateur ne peut pas observer une négociation en direct. Un inventaire de parc construit à partir de suppositions produit un registre de suppositions, et le verdict UNKNOWN existe pour garder les champs non consignés visibles au lieu de silencieux.

## Licence

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
