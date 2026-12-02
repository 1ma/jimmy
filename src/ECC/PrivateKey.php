<?php

declare(strict_types=1);

namespace Bitcoin\ECC;

use Bitcoin\Encoding;
use Bitcoin\Hashing;
use Bitcoin\Network;

final readonly class PrivateKey
{
    public \GMP $secret;
    public PublicKey $pubKey;

    public function __construct(#[\SensitiveParameter] \GMP $secret)
    {
        if ($secret < 1 || $secret >= S256Params::N()) {
            throw new \InvalidArgumentException('A valid private key must be in the [1,N) range');
        }

        $this->secret = $secret;

        if (\function_exists('secp256k1_ec_pubkey_create')) {
            if (false !== ($extPub = secp256k1_ec_pubkey_create($this->ser256()))) {
                $uncompressed = secp256k1_ec_pubkey_serialize($extPub, \SECP256K1_EC_UNCOMPRESSED);
                $this->pubKey = new PublicKey(
                    new S256Field(substr($uncompressed, 1, 32)),
                    new S256Field(substr($uncompressed, 33, 32)),
                    $extPub
                );

                return;
            }
        }

        $this->pubKey = S256Params::G()->scalarMul($this->secret);
    }

    public function tweak(\GMP $t): self
    {
        return new self(gmp_div_r($this->secret + $t, S256Params::N()));
    }

    /**
     * Sign a message using traditional ECDSA.
     */
    public function ecdsa(\GMP $z): Signature
    {
        if (\function_exists('secp256k1_ecdsa_sign')) {
            if (false !== ($sig = secp256k1_ecdsa_sign(Encoding\Endian::toBE($z, 32), $this->ser256()))) {
                $ser = secp256k1_ecdsa_signature_serialize_compact($sig);

                return new Signature(gmp_import(substr($ser, 0, 32)), gmp_import(substr($ser, 32, 32)), ext: $sig);
            }
        }

        $k = $this->computeRFC6979KParam($z);

        $r    = S256Params::G()->scalarMul($k)->x->num;
        $kInv = gmp_powm($k, S256Params::N() - 2, S256Params::N());
        $s    = (($z + $r * $this->secret) * $kInv) % S256Params::N();

        if ($s > S256Params::Ndiv2()) {
            $s = S256Params::N() - $s;
        }

        return new Signature($r, $s);
    }

    /**
     * Sign a message using BIP-340 Schnorr.
     */
    public function schnorr(string $msg, ?string $auxRand = null): Signature
    {
        if (null !== $auxRand && 32 !== \strlen($auxRand)) {
            throw new \InvalidArgumentException('auxRand must be exactly 32 bytes long');
        }

        if (\function_exists('secp256k1_schnorrsig_sign32') && 32 === \strlen($msg)) {
            if (false !== ($keypair = secp256k1_keypair_create($this->ser256()))) {
                if (false !== ($sig64 = secp256k1_schnorrsig_sign32($msg, $keypair, $auxRand))) {
                    return new Signature(gmp_import(substr($sig64, 0, 32)), gmp_import(substr($sig64, 32, 32)), true);
                }
            }
        }

        $d0 = $this->secret;
        $P  = $this->pubKey;

        $d = $P->hasEvenY() ? $d0 : S256Params::N() - $d0;

        $t = Encoding\Endian::toBE($d, 32) ^ Hashing::taggedHash('BIP0340/aux', $auxRand);

        $k0 = gmp_import(Hashing::taggedHash('BIP0340/nonce', $t.Encoding\Endian::toBE($P->x->num, 32).$msg)) % S256Params::N();
        if (0 == $k0) {
            throw new \InvalidArgumentException('Failure. This happens only with negligible probability. Sipa dixit.');
        }

        $R = S256Params::G()->scalarMul($k0);
        if ($R->atInfinity()) {
            throw new \InvalidArgumentException('Failure. This should not happen either');
        }

        $k = $R->hasEvenY() ? $k0 : S256Params::N() - $k0;

        $e = gmp_import(Hashing::taggedHash('BIP0340/challenge', Encoding\Endian::toBE($R->x->num, 32).Encoding\Endian::toBE($P->x->num, 32).$msg)) % S256Params::N();

        return new Signature($R->x->num, gmp_div_r($k + ($e * $d), S256Params::N()), true);
    }

    public static function fromWIF(string $wif): self
    {
        try {
            $decodedWif = Encoding\Base58::decode($wif, check: true);
        } catch (\InvalidArgumentException) {
            throw new \InvalidArgumentException('Invalid WIF data: '.$wif);
        }

        if (!\in_array(\strlen($decodedWif), [33, 34]) || !\in_array($decodedWif[0], ["\x80", "\xef"])) {
            throw new \InvalidArgumentException('Invalid WIF key: '.bin2hex($decodedWif));
        }

        return new self(gmp_init('0x'.bin2hex(substr($decodedWif, 1, -1))));
    }

    public function wif(bool $compressed = true, Network $mode = Network::TESTNET): string
    {
        return Encoding\Base58::checksum(
            (Network::TESTNET === $mode ? "\xef" : "\x80").Encoding\Endian::toBE($this->secret, 32).($compressed ? "\x01" : '')
        );
    }

    /**
     * Computes a deterministic but unique k value from the
     * given e value (secret) and z value (message to sign).
     *
     * @see https://datatracker.ietf.org/doc/html/rfc6979
     */
    private function computeRFC6979KParam(\GMP $z): \GMP
    {
        if ($z > S256Params::N()) {
            $z -= S256Params::N();
        }

        $zBytes = Encoding\Endian::toBE($z, 32);
        $eBytes = Encoding\Endian::toBE($this->secret, 32);

        $k = str_repeat("\x00", 32);
        $v = str_repeat("\x01", 32);

        $k = Hashing::sha256hmac($v."\x00".$eBytes.$zBytes, $k);
        $v = Hashing::sha256hmac($v, $k);

        $k = Hashing::sha256hmac($v."\x01".$eBytes.$zBytes, $k);
        $v = Hashing::sha256hmac($v, $k);

        while (true) {
            $v         = Hashing::sha256hmac($v, $k);
            $candidate = gmp_import($v);
            if ($candidate >= 1 && $candidate < S256Params::N()) {
                return $candidate;
            }

            $k = Hashing::sha256hmac($v."\x00", $k);
            $v = Hashing::sha256hmac($v, $k);
        }
    }

    public function ser256(): string
    {
        return Encoding\Endian::toBE($this->secret, 32);
    }
}
