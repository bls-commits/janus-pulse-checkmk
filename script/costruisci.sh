#!/bin/bash
# Prepara la cartella da installare in /usr/lib/janus-pulse-checkmk e, se nfpm
# c'è, il pacchetto .deb. Uso: script/costruisci.sh VERSIONE [amd64|arm64]
set -eu
VERSIONE=${1:?versione}
ARCH=${2:-amd64}
RADICE=$(cd "$(dirname "$0")/.." && pwd)
LAVORO=${LAVORO:-$RADICE/dist/$ARCH}
rm -rf "$LAVORO"
mkdir -p "$LAVORO/albero/lib"
cp -R "$RADICE/janus_cmk" "$RADICE/bin" "$LAVORO/albero/"
find "$LAVORO/albero" -name '__pycache__' -type d -exec rm -rf {} +
sh "$RADICE/script/scarica-checkmk.sh" "$LAVORO/albero/checkmk"
# Python 3.13 autonomo (python-build-standalone, licenza PSF): Checkmk 2.5 vuole
# Python 3.12 o più recente e la sonda gira anche su Debian 12, che ha la 3.11.
PYTHON_RILASCIO=20261215
PYTHON_VERSIONE=3.13.18
case $ARCH in
amd64) PIATTAFORMA=manylinux2014_x86_64; TRIPLA=x86_64; IMPRONTA=ff74eb4cbfedf13968cb04545b4626bbcd1c05bf976f7dbaa625cb5143ef44b7 ;;
arm64) PIATTAFORMA=manylinux2014_aarch64; TRIPLA=aarch64; IMPRONTA=6ba18019c976442543df14609e3c8d32943a85dff417900cea3fc9290a61748d ;;
*) echo "architettura non prevista: $ARCH" >&2; exit 2 ;;
esac
ARCHIVIO=cpython-$PYTHON_VERSIONE+$PYTHON_RILASCIO-$TRIPLA-unknown-linux-gnu-install_only_stripped.tar.gz
curl -sSfL -o "$LAVORO/python.tar.gz" "https://github.com/astral-sh/python-build-standalone/releases/download/$PYTHON_RILASCIO/$ARCHIVIO"
echo "$IMPRONTA  $LAVORO/python.tar.gz" | sha256sum -c -
tar -xzf "$LAVORO/python.tar.gz" -C "$LAVORO/albero"
rm "$LAVORO/python.tar.gz"
# Solo l'interprete e la libreria standard che servono.
rm -rf "$LAVORO/albero/python/bin/idle"* "$LAVORO/albero/python/bin/pip"* "$LAVORO/albero/python/bin/pydoc"* \
	"$LAVORO/albero/python/lib/python3.13/"{test,idlelib,tkinter,turtledemo,ensurepip} \
	"$LAVORO/albero/python/lib/"tcl* "$LAVORO/albero/python/lib/"tk* "$LAVORO/albero/python/include"
chmod -R go-w "$LAVORO/albero"
# Le librerie dei controlli di Checkmk, alle versioni fissate, per Python 3.13.
python3 -m pip install --quiet --no-compile --only-binary=:all: --require-hashes \
	--platform "$PIATTAFORMA" --python-version 3.13 --implementation cp \
	--target "$LAVORO/albero/lib" -r "$RADICE/requisiti.txt"
# L'indice dei controlli: si costruisce qui, non sulla sonda, con lo stesso Python.
# Per un'altra architettura servono il Python 3.13 della macchina e le librerie
# compilate per lei: quelle del pacchetto non si caricano.
if [ "$ARCH" = "$(dpkg --print-architecture 2>/dev/null || echo amd64)" ]; then
	PY="$LAVORO/albero/python/bin/python3"
	LIBRERIE="$LAVORO/albero/lib"
else
	PY=${PYTHON_MACCHINA:-python3}
	LIBRERIE="$LAVORO/lib-macchina"
	python3 -m pip install --quiet --no-compile --only-binary=:all: --require-hashes \
		--python-version 3.13 --implementation cp --target "$LIBRERIE" -r "$RADICE/requisiti.txt"
fi
"$PY" -I -c 'import sys; sys.path[:0] = sys.argv[1:3]; from janus_cmk import caricatore, isolamento; import json; d = sys.argv[1] + "/checkmk"; i = caricatore.costruisci_indice(d); open(d + "/indice.json", "w").write(json.dumps(i, sort_keys=True)); print(len(i["controlli"]), "controlli")' "$LAVORO/albero" "$LIBRERIE"
rm -rf "$LAVORO/lib-macchina"
if command -v nfpm >/dev/null; then
	export VERSIONE ARCH
	# nfpm non sostituisce le variabili nei percorsi dei file.
	sed -e "s|\${LAVORO}|$LAVORO|g" "$RADICE/packaging/nfpm.yaml" > "$LAVORO/nfpm.yaml"
	(cd "$RADICE" && nfpm package -f "$LAVORO/nfpm.yaml" -p deb -t "$LAVORO/")
fi
