cd "$(dirname "$0")/.."; export PYTHONPATH=.
T=$(mktemp -d); cp -r nusamart $T/; mkdir $T/artifacts; cp artifacts/model.joblib $T/artifacts/; cd $T; export PYTHONPATH=$T
python -m nusamart.target & A=$!; python -m uvicorn nusamart.siem_soar:app --port 18002 --log-level error & B=$!; sleep 4
req(){ curl -s --interface 127.9.0.7 -o /dev/null -w "login dari 127.9.0.7 -> HTTP %{http_code}\n" -d password=salah http://127.0.0.1:18080/login; }
hook(){ curl -s -H 'Content-Type: application/json' -d '{"src_ip":"127.9.0.7","label":"brute_force","threat_score":0.99}' http://127.0.0.1:18002/webhook; echo; }
req; echo "webhook hit 1:"; hook; echo "webhook hit 2:"; hook; req
kill $A $B
