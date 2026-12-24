#!/bin/sh
# Scarica i sorgenti di Checkmk Community alla versione fissata e li riunisce in
# un solo albero «cmk/» nella cartella indicata (predefinita: ./checkmk).
# L'integrità è quella di git: si scarica il commit per identificativo, non
# un'etichetta che potrebbe essere spostata.
set -eu
VERSIONE=v2.5.0p24
COMMIT=17d0703107bd6e54f04a9e18c4c294a9db0f7bf1
DEST=${1:-checkmk}
LAVORO=$(mktemp -d)
trap 'rm -rf "$LAVORO"' EXIT
git -C "$LAVORO" init -q
git -C "$LAVORO" remote add origin https://github.com/Checkmk/checkmk
git -C "$LAVORO" sparse-checkout set --no-cone /COPYING /cmk/plugins/ \
	/packages/cmk-plugin-apis/cmk/ /packages/cmk-ccc/cmk/ /packages/cmk-plugins/cmk/
git -C "$LAVORO" fetch -q --depth 1 --filter=blob:none origin "$COMMIT"
git -C "$LAVORO" checkout -q "$COMMIT"
test "$(git -C "$LAVORO" rev-parse HEAD)" = "$COMMIT"
rm -rf "$DEST"
mkdir -p "$DEST/cmk"
cp "$LAVORO/COPYING" "$DEST/COPYING"
cp -R "$LAVORO/cmk/plugins" "$DEST/cmk/plugins"
for p in cmk-plugin-apis cmk-ccc cmk-plugins; do
	cp -R "$LAVORO/packages/$p/cmk/." "$DEST/cmk/"
done
# Solo i controlli: grafici, regole dell'interfaccia e agenti speciali non servono.
find "$DEST/cmk/plugins" -mindepth 2 -maxdepth 2 -type d \
	! -name agent_based ! -name lib -exec rm -rf {} +
find "$DEST" -name '__pycache__' -type d -exec rm -rf {} +
printf '%s %s\n' "$VERSIONE" "$COMMIT" > "$DEST/VERSIONE"
echo "Checkmk $VERSIONE in $DEST"
