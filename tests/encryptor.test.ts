import { test } from "node:test";
import assert from "node:assert/strict";
import Encryptor from "../mod.ts";

// Made with Node's own aes-256-gcm; SwiftEncryptor's tests use the same values.
const secret = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const iv = "ZGVmZ2hpamtsbW5v";
const context = "request\nPATCH\n/v1/users/é";
const plaintext = '{"role":"member – ü"}';
const hashes = {
    app: "MzmsCRWMdKQcDzqFuAAY3aBClSpI0NEP0Mfd2wL0U0CVAZmnP7d97Q==",
    browser: "3339ac09158c74a41c0f3a85b80018dda042952a48d0d10fd0c7dddb02f45340950199a73fb77ded",
} as const;

for (const platform of ["app", "browser"] as const) {
    test(`${platform}: reads the shared test message`, async () => {
        const content = { iv, hash: hashes[platform] };
        assert.equal(await Encryptor.decryptContent({ content, secret, platform, context }), plaintext);
    });

    test(`${platform}: round trip, with and without a context`, async () => {
        for (const context of [undefined, "a"]) {
            const content = await Encryptor.encryptContent({ content: plaintext, secret, platform, context });
            assert.equal(await Encryptor.decryptContent({ content, secret, platform, context }), plaintext);
        }
    });
}

test("a message for something else is refused", async () => {
    const content = { iv, hash: hashes.app };
    await assert.rejects(Encryptor.decryptContent({ content, secret, platform: "app", context: "request\nPATCH\n/v1/users/b" }));
    await assert.rejects(Encryptor.decryptContent({ content, secret, platform: "app" }));
});

test("a change to any byte is refused", async () => {
    for (const field of ["iv", "hash"] as const) {
        const content = { iv, hash: hashes.app };
        const length = Buffer.from(content[field], "base64").length;
        for (let i = 0; i < length; i++) {
            const bytes = Buffer.from(content[field], "base64");
            bytes[i]! ^= 1;
            const changed = { ...content, [field]: bytes.toString("base64") };
            await assert.rejects(Encryptor.decryptContent({ content: changed, secret, platform: "app", context }));
        }
    }
});
