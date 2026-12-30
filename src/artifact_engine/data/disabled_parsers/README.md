# Parsers kept but not run

The engine loads manifests from `data/parsers/` only. A manifest here keeps
its handler in the repository, tested, without running it in a case. Moving
it back to `data/parsers/<os>/` turns it on again, and then it must leave
`data/retired_parsers.yaml`, which removes its tables from parsed cases.

- `art_browser.yaml` (`handlers/win_browser.py`): browser history and
  downloads read natively. Off since v0.7.222: `art_browser_hindsight` records
  the same and more, and two tables of one history were a duplicate.
