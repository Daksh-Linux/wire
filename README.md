<p align="center"><img src="icons/192.png" width="76" alt="Wire app icon"></p>
<h1 align="center">Wire</h1>
<p align="center"><strong>From your phone to your laptop, without emailing yourself a file.</strong></p>
<p align="center"><a href="#try-it">Try it</a> &nbsp;·&nbsp; <a href="#run-locally">Run locally</a> &nbsp;·&nbsp; <a href="#your-data">Your data</a> &nbsp;·&nbsp; <a href="LICENSE">MIT</a></p>

<p align="center">
  <img src="docs/send.png" alt="Sending sunrise.jpg from the phone to Studio laptop" width="48%">
  <img src="docs/receive.png" alt="The same sunrise.jpg waiting for download on Studio laptop" width="48%">
</p>

*Left, a phone sending sunrise.jpg to Studio laptop. Right, the laptop showing the same file in its incoming queue.*

Choose the receiving device, pick a file or paste text, and press **Send**. Wire tries a direct connection when possible. If the two browsers cannot connect directly, the server can hold the transfer for pickup.

## Try it

1. Open Wire in two browser profiles. Create an account in the first and sign in with the same account in the second.
2. Rename the devices **Travel phone** and **Studio laptop**.
3. Pick **Studio laptop** on the phone and send a small file.
4. On the laptop, open **Incoming** and download it. You can send a link or a few lines of text back the same way.

The two-profile walkthrough runs entirely on one computer. To connect physical devices, both browsers need a reachable, trusted HTTPS origin for the same installation.

## Run locally

Use Python 3.12 or newer. From a terminal on macOS or Linux, run

```sh
git clone https://github.com/Daksh-Linux/wire.git
cd wire
python3 server.py
```

Open [127.0.0.1 on port 8765](http://127.0.0.1:8765/). Core transfers work with the Python standard library. The default listener accepts connections from this computer only. For a real deployment place it behind HTTPS, restrict who can register and review the storage limits first.

## Your data

Account data and transfers live in `users.json` and `users/`. Server-backed files can be read by the server operator. The file limit for that route is 100 MiB, with 500 MiB of pending file storage per account and a 14-day expiry. Do not assume end-to-end encryption for relayed files.

## Checks

```sh
python3 -m unittest test_transfer
```

The test creates two sessions and checks the downloaded bytes. Browser push is optional. It needs the dependencies in [requirements.txt](requirements.txt), your own VAPID keys and a valid `WIRE_PUSH_CONTACT`. Keep private keys outside version control.

## License

[MIT](LICENSE) covers the original application code.
