// Fictional messages for the sample buttons. Domains use the reserved .example TLD and IPs come from documentation ranges.
export const SAFE_SAMPLE = `Delivered-To: bookings@travel-agent.example
Received: by 2002:a05:6a10:8f0b:b0:5c1:22aa:9d01 with SMTP id k11csp221903pxx;
        Mon, 7 Dec 2026 02:14:09 -0800 (PST)
Received: from mail.reisebuero-nord.example (mail.reisebuero-nord.example. [203.0.113.45])
        by mx.google.com with ESMTPS id a1si998877wrx.21.2026.12.07.02.14.08
        for <bookings@travel-agent.example>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 7 Dec 2026 02:14:08 -0800 (PST)
Received-SPF: pass (google.com: domain of anfrage@reisebuero-nord.example designates 203.0.113.45 as permitted sender) client-ip=203.0.113.45;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@reisebuero-nord.example header.s=s1 header.b=Xy12Ab;
       spf=pass (google.com: domain of anfrage@reisebuero-nord.example designates 203.0.113.45 as permitted sender) smtp.mailfrom=anfrage@reisebuero-nord.example;
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=reisebuero-nord.example
Return-Path: <anfrage@reisebuero-nord.example>
Received: from [192.168.1.20] (pc-12.office.reisebuero-nord.example [198.51.100.7])
        by mail.reisebuero-nord.example with ESMTPSA id 4f9a2c;
        Mon, 7 Dec 2026 11:13:51 +0100
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=reisebuero-nord.example; s=s1;
        h=From:To:Subject:Date; bh=Zm9vYmFy; b=Xy12Ab
From: "Reisebuero Nord" <anfrage@reisebuero-nord.example>
To: bookings@travel-agent.example
Subject: =?utf-8?Q?Group_trip_request_M=C3=A4rz_2027?=
Date: Mon, 7 Dec 2026 11:13:49 +0100
Message-ID: <20261207101349.4f9a2c@reisebuero-nord.example>
MIME-Version: 1.0
X-Mailer: Microsoft Outlook 16.0
Content-Language: de
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable

Hello,

we are planning a group trip for 18 guests in M=C3=A4rz 2027.
Please send us your offer. Details: https://reisebuero-nord.example/gruppen

Viele Gr=C3=BC=C3=9Fe
Reisebuero Nord
--b1
Content-Type: application/pdf; name="Reiseplan.pdf"
Content-Disposition: attachment; filename="Reiseplan.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQKJcfsj6IKMSAwIG9iago8PC9UeXBlL0NhdGFsb2c+PgplbmRvYmoK
--b1--
`;

export const PHISHING_SAMPLE = `Delivered-To: finance@travel-agent.example
Received: by 2002:a05:6a10:8f0b:b0:5c1:22aa:9d01 with SMTP id k11csp551201pxx;
        Tue, 8 Dec 2026 19:42:30 -0800 (PST)
Received: from vps-77.cheap-host.example (vps-77.cheap-host.example. [198.51.100.23])
        by mx.google.com with ESMTP id z9si1122334plx.88.2026.12.08.19.42.29
        for <finance@travel-agent.example>;
        Tue, 8 Dec 2026 19:42:29 -0800 (PST)
Received-SPF: softfail (google.com: domain of transitioning billing@examplebank.example does not designate 198.51.100.23 as permitted sender) client-ip=198.51.100.23;
Authentication-Results: mx.google.com;
       spf=softfail (google.com: domain of transitioning billing@examplebank.example does not designate 198.51.100.23 as permitted sender) smtp.mailfrom=billing@examplebank.example;
       dmarc=fail (p=REJECT sp=REJECT dis=QUARANTINE) header.from=examplebank.example
Return-Path: <billing@examplebank.example>
Received: from localhost (unknown [192.0.2.99])
        by vps-77.cheap-host.example with SMTP;
        Tue, 8 Dec 2026 23:10:02 +0000
From: "Example Bank" <billing@examplebank.example>
Reply-To: verify@mail-secure.example
To: undisclosed-recipients:;
Subject: =?utf-8?Q?Your_account_is_locked=2C_verify_today?=
Date: Tue, 8 Dec 2026 23:09:58 +0000
Message-ID: <a81f@vps-77.cheap-host.example>
MIME-Version: 1.0
X-Spam-Flag: YES
Content-Type: multipart/mixed; boundary="zz"

--zz
Content-Type: text/html; charset="utf-8"
Content-Transfer-Encoding: 7bit

<p>Your account is locked. Verify within 24 hours:</p>
<p><a href="http://198.51.100.23/verify">https://examplebank.example/login</a></p>
<p><a href="https://bit.ly/3xYzQ">Download form</a></p>
--zz
Content-Type: text/html; name="Invoice_8812.pdf.html"
Content-Disposition: attachment; filename="Invoice_8812.pdf.html"
Content-Transfer-Encoding: base64

PGh0bWw+PC9odG1sPg==
--zz--
`;
