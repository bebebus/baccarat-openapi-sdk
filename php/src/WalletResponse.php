<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Bebebus\BaccaratSdk;

final class WalletResponse
{
    public const MAX_WALLET_BALANCES = 64;

    public static function normalizeCurrencyCode(string $currency): string
    {
        $code = strtoupper(trim($currency));
        if (preg_match('/\A[A-Z]{3}\z/', $code) !== 1) {
            throw new BaccaratSdkException(
                'currency must be a 3-letter ASCII code matching ^[A-Z]{3}$',
                'INVALID_ARGUMENT'
            );
        }
        return $code;
    }

    /**
     * @param list<array{currency: string, balance: string}>|null $balances
     * @return array<string, mixed>
     */
    public static function ok(
        string $traceId,
        string $username,
        string $currency,
        string $balance,
        ?int $timestamp = null,
        ?array $balances = null
    ): array {
        if (preg_match('/\A[0-9]+(?:\.[0-9]+)?\z/', $balance) !== 1) {
            throw new BaccaratSdkException(
                'WalletResponse::ok balance must be a non-empty non-negative decimal string matching ^\\d+(?:\\.\\d+)?$',
                'INVALID_ARGUMENT'
            );
        }
        $data = [
            'username' => $username,
            'currency' => $currency,
            'balance' => $balance,
            'timestamp' => $timestamp ?? (int) floor(microtime(true) * 1000),
        ];
        if ($balances !== null) {
            if (!array_is_list($balances)) {
                throw new BaccaratSdkException(
                    'WalletResponse::ok balances must be a list of [currency, balance] arrays',
                    'INVALID_ARGUMENT'
                );
            }
            if (count($balances) > self::MAX_WALLET_BALANCES) {
                throw new BaccaratSdkException(
                    'WalletResponse::ok balances exceeds max ' . self::MAX_WALLET_BALANCES . ' items',
                    'INVALID_ARGUMENT'
                );
            }
            if ($balances !== []) {
                $seen = [];
                $normalized = [];
                foreach ($balances as $item) {
                    if (!is_array($item) || !is_string($item['currency'] ?? null) || !is_string($item['balance'] ?? null)) {
                        throw new BaccaratSdkException(
                            'WalletResponse::ok balances item must contain string currency and balance',
                            'INVALID_ARGUMENT'
                        );
                    }
                    $code = self::normalizeCurrencyCode($item['currency']);
                    if (isset($seen[$code])) {
                        throw new BaccaratSdkException(
                            'WalletResponse::ok balances contains duplicate currency: ' . $code,
                            'INVALID_ARGUMENT'
                        );
                    }
                    $bal = $item['balance'];
                    if (preg_match('/\A[0-9]+(?:\.[0-9]+)?\z/', $bal) !== 1) {
                        throw new BaccaratSdkException(
                            'WalletResponse::ok balances[' . $code . '] balance must be a non-empty non-negative decimal string',
                            'INVALID_ARGUMENT'
                        );
                    }
                    $seen[$code] = true;
                    $normalized[] = ['currency' => $code, 'balance' => $bal];
                }
                $data['balances'] = $normalized;
            }
        }
        return [
            'traceId' => $traceId,
            'status' => StatusCode::SC_OK,
            'data' => $data,
        ];
    }

    /** @return array<string, mixed> */
    public static function error(string $traceId, string $status, string $message = ''): array
    {
        $st = trim($status);
        if (!StatusCode::isValidErrorCode($st)) {
            throw new BaccaratSdkException(
                'WalletResponse::error status must be a valid non-SC_OK operator error StatusCode',
                'INVALID_ARGUMENT'
            );
        }
        $res = [
            'traceId' => $traceId,
            'status' => $st,
        ];
        if ($message !== '') {
            $res['message'] = $message;
        }
        return $res;
    }
}
