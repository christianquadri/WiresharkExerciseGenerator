#!/bin/sh


for yaml in examples/*.yaml; do
  nome="${yaml##*/}"  # Prende il nome del file senza la cartella
  ./generate.sh "$yaml" "${nome%.yaml}"  # Usa il nome senza .yaml
done


