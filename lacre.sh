# Lacre pos-quantico do ids.log com ML-DSA-65 (NIST FIPS 204)
cd "$HOME"
if [ ! -f chave_lacre.pem ]; then
  openssl genpkey -algorithm ML-DSA-65 -out chave_lacre.pem
  chmod 600 chave_lacre.pem
  openssl pkey -in chave_lacre.pem -pubout -out publica_lacre.pem
  echo "Chaves criadas."
fi
case "$1" in
  selar)
    openssl pkeyutl -sign -rawin -inkey chave_lacre.pem \
      -in ids.log -out ids.log.sig && echo "Log lacrado."
    ;;
  conferir)
    openssl pkeyutl -verify -rawin -pubin -inkey publica_lacre.pem \
      -in ids.log -sigfile ids.log.sig
    ;;
  *)
    echo "Use: bash lacre.sh selar   ou   bash lacre.sh conferir"
    ;;
esac
