# Introduction
This is a testing repo, and this Readme is specifically for Guruprasad.

The actual sample Vue project to check out is vuejsonsigntester folder. It contains a Vue app which is in docker. 

## Install jsonsigner

Check the releases section. It has a zip file. Unzip it. It has a keys folder and an exe. On executing the exe, the service starts at 5050 on localhost and listens for the browser call. I have also kept a private key in keys folder in case the PKI is not detected for some reason. The PIN for both is 123456789.

By the way the source code for this service is in jsonsigner folder.

## Start Vue App

1. First Time
`docker compose up`

2. After any change in the image

`docker compose build --no-cache`

## Using the app
<img width="866" height="509" alt="image" src="https://github.com/user-attachments/assets/6c5f999b-41e7-4643-953a-54c30189c598" />

Navigate to 127.0.0.1:7070 or the IP in which you serve it
Enter any json and click 'Sign json'. It should open a popup which is listening at 127.0.0.1:5050, provided it is already running.
Now it should show the dongle and the keys. You can sign it and the app will show the signed payload an qr.

## Stop

`docker compose down`

## Main Task

The function to be used by material module is in 'VueSRCforMaterialModule' folder. In the vue project it is kept in 'vuejsonsigntester/src/lib/' folder. You have use that. QR has to be made by material module app.

## Preferred Task

The signature is required only during three times, 
1. The approval of the pass.
2. The approval of arrival.
3. The approval of return.

The signature has to be taken and stored in 'passes' table for approval and 'transactions' table for arrival and return. One signature for each pass and one signature for each transaction.

The Approval signature on pass only the following fields are required:
{pn:"passno", d:"in/out", ty:"r/nr", dor: "ddmmyy", itms:{ i:"name",q:"no"}}

The signature on arrival or return transaction only following fields are required
{pn:"passno",ty:"a/r",itms:{ i:"name",q:"no"}}

This json will be sent to client for approval. it is signed and the returned json is changed to QR by material module.

The final completed will have number of QR equal to number of signatures, one qr for each signature.
