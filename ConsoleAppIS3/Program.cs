using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

class Program
{
    static void Main()
    {
        //Параметры
        string CODE = "22221210311724";

        int LAST2 = 24;
        int LAST4 = 1724;
        int SUM = 30;

        int TOKEN_LEN = 16;
        int N = 29;
        int SEED = LAST4;

        Console.WriteLine($"Вариант: {CODE}");
        Console.WriteLine($"TOKEN_LEN = {TOKEN_LEN}");
        Console.WriteLine($"N = {N}");
        Console.WriteLine($"SEED = {SEED}");
        Console.WriteLine();

        //Генерация токенов
        string[] prngTokens = new string[N];
        string[] csprngTokens = new string[N];

        for (int i = 0; i < N; i++)
        {
            prngTokens[i] = TokenPRNG(SEED + i, TOKEN_LEN);
            csprngTokens[i] = TokenCSPRNG(TOKEN_LEN);
        }

        Console.WriteLine("=== PRNG токены (первые 5) ===");
        for (int i = 0; i < 5; i++)
            Console.WriteLine(prngTokens[i]);

        Console.WriteLine("\n=== CSPRNG токены (первые 5) ===");
        for (int i = 0; i < 5; i++)
            Console.WriteLine(csprngTokens[i]);

        File.WriteAllLines($"prng_tokens_{LAST4}.txt", prngTokens);
        File.WriteAllLines($"csprng_tokens_{LAST4}.txt", csprngTokens);

        //Уязвимость
        Console.WriteLine("\n=== Уязвимость PRNG ===");

        string tokenA = TokenPRNG(SEED, TOKEN_LEN);
        string tokenB = TokenPRNG(SEED, TOKEN_LEN);

        Console.WriteLine("Token A: " + tokenA);
        Console.WriteLine("Token B: " + tokenB);
        Console.WriteLine("Совпадают: " + (tokenA == tokenB ? "ДА" : "НЕТ"));

        //Атака
        string attacker = AttackerRebuild(SEED, TOKEN_LEN);

        Console.WriteLine("\nАтакующий восстановил:");
        Console.WriteLine(attacker);
        Console.WriteLine("Совпадает с A: " + (attacker == tokenA ? "ДА" : "НЕТ"));

        //Исправление
        Console.WriteLine("\n=== CSPRNG (исправление) ===");

        string safeA = TokenCSPRNG(TOKEN_LEN);
        string safeB = TokenCSPRNG(TOKEN_LEN);

        Console.WriteLine("Token A: " + safeA);
        Console.WriteLine("Token B: " + safeB);
        Console.WriteLine("Совпадают: " + (safeA == safeB ? "ДА" : "НЕТ"));
    }

    //PRNG (НЕБЕЗОПАСНО)
    static string TokenPRNG(int seed, int len)
    {
        Random rnd = new Random(seed);
        byte[] bytes = new byte[len];

        for (int i = 0; i < len; i++)
            bytes[i] = (byte)rnd.Next(0, 256);

        return ToHex(bytes);
    }

    //CSPRNG (БЕЗОПАСНО)
    static string TokenCSPRNG(int len)
    {
        byte[] bytes = new byte[len];
        using (var rng = new RNGCryptoServiceProvider())
        {
            rng.GetBytes(bytes);
        }
        return ToHex(bytes);
    }

    //Атака
    static string AttackerRebuild(int seed, int len)
    {
        return TokenPRNG(seed, len);
    }

    //HEX
    static string ToHex(byte[] data)
    {
        StringBuilder sb = new StringBuilder();

        foreach (byte b in data)
            sb.Append(b.ToString("X2"));

        return sb.ToString();
    }
}