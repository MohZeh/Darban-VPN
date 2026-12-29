# Connect a device

[Back to README](../../README.md) · [فارسی](../fa/connect-devices.md)

For the person who received a link or a `.ovpn` file. The app is **OpenVPN Connect**, from the OpenVPN project.

## Get the profile

1. Open the link you received. If the browser warns that the connection is not private, go on only if the sender told you to expect it for this link: choose **Advanced** and then **Continue**. Otherwise stop, and ask the sender.
2. Do this on the device you want to connect. Press **Download profile**. On Android the page may also have the button **Open in OpenVPN Connect**, which is quicker: see [Android](#android).
3. Open the downloaded file. On most phones it opens in OpenVPN Connect; the steps for each device are below.

The link works until its time is up, or until a connection with this profile is seen, whichever comes first. Until then you can open it and download the file again. The page is in Persian when your device's language is Persian, and in English otherwise.

The file holds a private key. Do not share or publish it.

## Android

First install [OpenVPN Connect from Google Play](https://play.google.com/store/apps/details?id=net.openvpn.openvpn).

**With the button.** The page shows **Open in OpenVPN Connect** only on Android, and only when the link has a trusted certificate.

1. Press **Open in OpenVPN Connect**. The app opens and asks about the profile.
2. Accept the profile, and press **Connect**.

If the page does not have this button, or nothing happens when you press it, use the file.

**With the file:**

1. On the page, press **Download profile**.
2. Open the app and go to **My Profiles**.
3. Press the add icon, then **Upload File**, and choose the downloaded `.ovpn` file.
4. Confirm the import, and press **Connect**.

## iPhone and iPad

1. Install [OpenVPN Connect from the App Store](https://apps.apple.com/app/openvpn-connect/id590379981).
2. After downloading the file, open it from the **Files** app and share it to **OpenVPN**. If that option is missing, save it in **Files › On My iPhone** first, and share it from there. Avoid cloud storage: the file holds your private key.
3. Confirm the import, and press **Connect**.

## Windows and macOS

1. Install [OpenVPN Connect from openvpn.net](https://openvpn.net/client/).
2. Double-click the downloaded `.ovpn` file, or drag it onto the app.
3. Confirm the import, and press **Connect**.

## Linux

On Ubuntu or Debian, install the client and start it with the file. Run the second command in the folder that holds the file, for example after `cd ~/Downloads`, and write the real name of your file instead of `client1.ovpn`. Other distributions have the same `openvpn` package in their own package manager.

```bash
sudo apt install -y openvpn
```

```bash
sudo openvpn --config client1.ovpn
```

**You should see:** `Initialization Sequence Completed`. Press `Ctrl+C` to disconnect. This simple form does not change the DNS settings of your computer.

## Check that it works

While connected, open [api.ipify.org](https://api.ipify.org). It should show the address of the VPN server, not your usual one. If the administrator chose a split tunnel, only part of the traffic goes through the VPN, and this page shows your usual address; that is not an error.

**If it does not connect:** tell the server administrator, and see [Troubleshooting](troubleshooting.md).

## Keep the internet off without the VPN

When the server ends your connection, for example because your data volume is used up, OpenVPN Connect turns off and the device goes on using the internet without the VPN. The server cannot prevent this; it is a setting of your device.

**Android** (the names differ between phones):

1. Open the system **Settings** and go to **Network & internet** (or **Connections**), then **VPN**.
2. Press the gear icon beside **OpenVPN Connect**.
3. Turn on **Always-on VPN**, and then **Block connections without VPN**.

With blocking on, the device has **no internet at all** until the VPN connects again. After your volume ends, that lasts until it is renewed or you turn the setting off.

**iPhone and iPad:** OpenVPN describes a kill switch for each profile: edit the profile in OpenVPN Connect and turn on **Kill Switch**. While it is on, expect no internet without the VPN.

**Windows and macOS:** OpenVPN Connect has **Seamless Tunnel** in its settings, which blocks the internet while the VPN is paused or reconnecting. OpenVPN's documentation does not say that it blocks after the server ends the connection, so do not count on it for that.

We have not tried these settings on each device. See OpenVPN's guides for [Android](https://openvpn.net/connect-docs/tutorials/tutorial--enable-always-on-vpn-in-openvpn-connect-on-android/), [iPhone](https://blog.openvpn.net/profile-based-kill-switch-ios/) and [Seamless Tunnel](https://openvpn.net/connect-docs/tutorials/tutorial--turn-on-seamless-tunnel-to-ensure-secure-internet-browsing/).

## If the profile has a password

If the administrator locked the key, the app asks for a password. The administrator sends it separately from the link. Type it exactly as you received it. The password the tool suggests has no spaces or dashes; one the administrator chose may have spaces or symbols.

So that the app asks only once, turn on **Save private key password** when you import the profile, or later in the profile's settings.

## The name of the profile

The app shows the profile under the client's name. If it shows the server address instead, you can rename the profile in its settings.

## If screens look different

App screens change over time. See [OpenVPN's own guide to importing a profile](https://openvpn.net/connect-docs/import-profile/).
