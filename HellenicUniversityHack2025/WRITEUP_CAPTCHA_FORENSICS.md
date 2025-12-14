**Challenge Name:** reCAPTCHA V3 Security
* **Category:** Forensics / Web
* **Difficulty:** Easy
* **Author:** Unknown

## TL;DR
The challenge presents a fake CAPTCHA page that utilizes a **Clipboard Hijacking (Pastejacking)** attack. The JavaScript on the page obfuscates a malicious payload using Base64 encoding. De-obfuscating the script reveals the flag hidden inside a Windows `mshta` command.


The provided file is a standalone HTML document styled to look like a legitimate Google reCAPTCHA verification page. It instructs the user to perform a specific set of keyboard actions (`Win + R`, `Ctrl + V`) to "verify" their humanity.

## Initial Analysis / Recon 
Upon opening `index.html` in a code editor, the social engineering nature of the challenge becomes immediately apparent. The text prompts the user to open the Windows Run dialog (`Win + R`) and paste content (`Ctrl + V`). This suggests that the "Verify" button is actually copying malicious code to the clipboard.

We focus our attention on the `<script>` block at the bottom of the file. It contains heavily obfuscated JavaScript using a common array-rotation technique (often seen in generic packers).

```javascript
/* Snippet of the obfuscated code */
function _0xbee7(){var _0x219ae2=['textarea', ... 'atob', ...]; ...}
...
document[_0x202e0e(0x7c)](_0x202e0e(0x83))['onclick']=function(){
    var _0x390638=_0x202e0e;
    // The payload injection line
    _0x5bd9ab['value']=decodeURIComponent(escape(window[_0x390638(0x7a)]('bXNodGEgRkxBR3tZMHVfbjMzZF9UMF9iM19jNHVjaTB1c193MXRIX0M0cHRDaGF9')));
    ...
    document['execCommand']('copy');
};

```

**Rabbit Holes:**

* **Rendering the HTML:** While opening the file in a browser allows you to interact with it, simply clicking the button and pasting the result into Notepad would solve the challenge. However, running `mshta` commands blindly (as the challenge instructs via the Run dialog) is dangerous practice, even in a CTF. Static analysis is the safe path.

## The Solution (Step-by-Step)
### Step 1: Analyze the Payload Delivery
The script creates an `onclick` event handler. Inside this handler, it targets an element, sets its value, and executes `document['execCommand']('copy')`. This confirms the "Pastejacking" suspicion.

We need to see *what* is being copied. The relevant line is:

```javascript
_0x5bd9ab['value'] = decodeURIComponent(escape(window[_0x390638(0x7a)]('bXNodGEgRkxBR3tZMHVfbjMzZF9UMF9iM19jNHVjaTB1c193MXRIX0M0cHRDaGF9')))

```

### Step 2: De-obfuscate the Encoding Method
The function `_0x390638(0x7a)` is retrieving a string from the string array defined at the start of the script (`_0xbee7`). In this type of obfuscation, `0x7a` usually maps to a specific index.

Looking at the raw array in `_0xbee7`:
`['textarea','735354NsitXj', ... 'atob', ...]`

While we could reverse the rotation logic to find the exact index, the pattern `window[FUNCTION](STRING)` strongly implies a decoding routine. Given the input string character set (Alphanumeric + `+` `/` `=`), this is almost certainly **Base64**, making the function `atob`.

### Step 3: Decode the Payload
We extract the Base64 string:
`bXNodGEgRkxBR3tZMHVfbjMzZF9UMF9iM19jNHVjaTB1c193MXRIX0M0cHRDaGF9`

We can decode this using the terminal or CyberChef.

```bash
echo "bXNodGEgRkxBR3tZMHVfbjMzZF9UMF9iM19jNHVjaTB1c193MXRIX0M0cHRDaGF9" | base64 -d

mshta FLAG{Y0u_n33d_T0_b3_c4uci0us_w1tH_C4ptCha}
```



### Step 4: Analyze the Result
The decoded output is:
`mshta FLAG{Y0u_n33d_T0_b3_c4uci0us_w1tH_C4ptCha}`

* **mshta:** This is a Windows native binary used to execute `.hta` (HTML Application) files. Attackers use this to execute arbitrary code "living off the land" (LOLBins) to bypass basic antivirus detection.
* **The Flag:** The flag is embedded directly in the arguments.

## The Flag
```text
FLAG{Y0u_n33d_T0_b3_c4uci0us_w1tH_C4ptCha}

```
