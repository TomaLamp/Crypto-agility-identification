# Mini-repo d'exemples

Ces fichiers ne sont **jamais exécutés** : l'outil les lit seulement. Ils
servent de cas de test (voir `tests/test_exemples.py`).

Convention : chaque ligne qui doit déclencher une alerte porte un
commentaire `# attendu: <règle>/<sévérité>`, par exemple

```python
key = b"1234secret5678ab"  # attendu: R1/ERROR
```

Plusieurs alertes sur la même ligne : `# attendu: R2/WARNING, R4/WARNING`.

Le test vérifie, pour chaque fichier, que l'outil trouve **exactement**
les alertes annoncées : ni plus (faux positif), ni moins (faux négatif).
Un fichier sans aucun commentaire `attendu` ne doit donc produire aucune
alerte : c'est un fichier de cas négatifs.

Le dossier analysé par les tests est `tests/exemples/` lui-même : les
chemins comme `r01_cle_en_dur/tests/...` sont donc vus comme des fichiers de
test, et `r02_algorithme_fige/app/crypto.py` comme le module crypto
autorisé.
