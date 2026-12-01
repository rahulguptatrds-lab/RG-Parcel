# RG Parcel

RG Parcel is a dependency-free, end-to-end encrypted file sharing app. Your browser encrypts each 4 MB file chunk with AES-256-GCM before uploading it. The random 256-bit decryption key is generated in your browser and is never sent to the server. The server stores ciphertext and encrypted file names/sizes. Recipients need both the share link and the separate key to decrypt files.

## Run it

1. Install Node.js 18 or newer.
2. In this folder, run `node server.js`.
3. Open [http://127.0.0.1:3000](http://127.0.0.1:3000).

Files and transfer metadata are stored in `data/`. Set `PARCEL_DATA_DIR` to choose another storage directory. Set `PORT` to change the port. The server binds to `127.0.0.1` by default. Set `HOST=0.0.0.0` only when you intend to make it reachable on your network.

## Sharing with other people

The share link uses the address where the app is hosted. For recipients outside your computer to access it, deploy the app on a server with persistent disk and a public HTTPS URL, then use a reverse proxy such as Caddy or nginx. Configure that proxy to allow request bodies of at least 50 GB and long upload timeouts. HTTPS should terminate at the proxy; the built-in Node server is plain HTTP and is intended to sit behind it.

Each transfer is limited to 50 GB total and 100 files. Expiry choices are 1, 3, 7, or 30 days. Download caps apply separately to each file. Expired files are cleaned up hourly. Email delivery and user accounts are not implemented.

## Encryption and key handling

After an upload, copy the share link and the private decryption key separately. Give the key to the intended recipient through a different trusted channel (for example, link by email and key by phone). Anyone who gets both can decrypt the files. If the key is lost, the files cannot be recovered. RG Parcel cannot reset or retrieve it.

Use HTTPS for any public deployment. The built-in server is plain HTTP; when deployed, terminate HTTPS at a reverse proxy and do not expose the Node port directly to the internet. Encryption protects file contents even from the storage server, while HTTPS protects the link and key as they travel between a browser and the site.
