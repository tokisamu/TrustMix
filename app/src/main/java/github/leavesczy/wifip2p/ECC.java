package github.leavesczy.wifip2p;

import android.os.Build;
import android.util.Log;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Random;
import java.security.SecureRandom;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Collections;
import java.util.concurrent.ForkJoinPool;

public class ECC {

    private static final SecureRandom secureRandom = new SecureRandom();
    //private static final BigInteger CURVE_ORDER = new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D"); // secp256r1 order
    //private static final BigInteger CURVE_ORDER = new BigInteger("26959946667150639794667015087019625940457807714424391721682722368061"); // secp256r1 order
    private static final BigInteger CURVE_ORDER = new BigInteger("1234567654321");
    private static final Map<BigInteger, Point> koblitzCache = new ConcurrentHashMap<>();
    
    // Random number pool for performance optimization
    private static final int RANDOM_POOL_SIZE = 10000;
    private static final Object randomPoolLock = new Object();
    private static BigInteger[] randomPool = new BigInteger[RANDOM_POOL_SIZE];
    private static int randomPoolIndex = 0;
    private static boolean randomPoolInitialized = false;

    // Optimized Koblitz encoding using probabilistic approach with caching
    public static Point KoblitzEnc(PrimeCurve P, BigInteger m) {
        // Check cache first
        Point cached = koblitzCache.get(m);
        if (cached != null) return cached;
        
        Integer h = P.getH();
        BigInteger x = m.multiply(BigInteger.valueOf(h));
        FinitePrimeField field = P.getP();
        
        // Probabilistic approach: compute y² directly and check if it's a quadratic residue
        for (int i = 0; i < h; i++) {
            BigInteger currentX = x.add(BigInteger.valueOf(i));
            currentX = field.mod(currentX);
            
            // Calculate y² = x³ + ax + b
            BigInteger x3 = field.mul(currentX, field.mul(currentX, currentX));
            BigInteger ax = field.mul(currentX, P.getA());
            BigInteger y2 = field.add(field.add(x3, ax), P.getB());
            
            // Fast quadratic residue check using Legendre symbol
            if (field.isResidue(y2)) {
                BigInteger y = field.sqrt(y2);
                if (y != null) {
                    Point result = new Point(currentX, y, 0);
                    koblitzCache.put(m, result); // Cache the result
                    return result;
                }
            }
        }
        
        return Point.INVALID;
    }

    // Optimized inverse encoding
    public static Point KoblitzInverseEnc(PrimeCurve P, BigInteger m, BigInteger maxM) {
        Point point = KoblitzEnc(P, m);
        return point.isValid() ? P.pointInverse(point) : Point.INVALID;
    }

    // Decodifica di Koblitz del punto p sulla curva prima P
    public static BigInteger KoblitzDec(PrimeCurve P, Point p) {
        Integer h = P.getH();
        //Log.d("ECCtest",p.getX().toString());
        BigInteger x = p.getX().divide(BigInteger.valueOf(h));
        return x;
    }



    public static Point[] ElGamalEnc(PrimeCurve P, BigInteger m, Point B, Point Pd) {
        Point pm = ECC.KoblitzEnc(P, m);
        BigInteger r = ECC.randomBigInteger();
        Point V = P.mul(B, r);
        Point rPd = P.mul(Pd, r);
        Point W = P.sum(pm, rPd);
        return new Point[]{V, W};
    }

    public static Point[] ElGamalInverseEnc(PrimeCurve P, BigInteger m, Point B, Point Pd,BigInteger maxM) {
        Point pm = ECC.KoblitzInverseEnc(P, m,maxM);
        BigInteger r = ECC.randomBigInteger();
        Point V = P.mul(B, r);
        Point rPd = P.mul(Pd, r);
        Point W = P.sum(pm, rPd);
        return new Point[]{V, W};
    }


    // Decodifica del messaggio (V, W) sulla curva prima P
    public static BigInteger ElGamalDec(PrimeCurve P, Point B, Point[] VW, BigInteger nD) {
        Point V = VW[0];
        //Log.d("ECCtest1",V.toString());
        Point W = VW[1];
        //Log.d("ECCtest2",W.toString());
        Point nDV = P.mul(V, nD);
        //Log.d("ECCtest3",nDV.toString());
        //Log.d("ECCtest4",W.getX().subtract(nDV.getX()).toString());
        if(W.getX().subtract(nDV.getX()).toString().equals("0"))
        {
            //Log.d("ECCtest4","0.toString()");
            return new BigInteger("0");
        }
        else {
            Point Pm = P.sub(W, nDV);
            BigInteger m = ECC.KoblitzDec(P, Pm);
            return m;
        }
    }


    public static Point[] ElPartDec(PrimeCurve P, Point B, Point[] VW, BigInteger nD) {
        Point V = VW[0];
        Point W = VW[1];
        Point nDV = P.mul(V, nD);
        Point Pm = P.sub(W, nDV);
        //BigInteger m = ECC.KoblitzDec(P, Pm);
        return new Point[]{V, Pm};
    }
    // Optimized shuffle using parallel processing and batch random generation
    public static ArrayList<Point[]> ElGamalShuffle(PrimeCurve P, Point B, ArrayList<Point[]> VWs, Point Pd) {
        int size = VWs.size();
        if (size == 0) return VWs;
        
        // Pre-generate all random values in batch
        BigInteger[] randoms = generateRandomBatch(size, CURVE_ORDER);
        
        // Pre-compute rPd values to avoid redundant multiplications
        Point[] rPdValues = new Point[size];
        for (int i = 0; i < size; i++) {
            rPdValues[i] = P.mul(Pd, randoms[i]);
        }
        
        // Parallel processing for large datasets
        if (size > 100) {
            ForkJoinPool customPool = new ForkJoinPool(Runtime.getRuntime().availableProcessors());
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    customPool.submit(() ->
                        VWs.parallelStream().forEach(vw -> {
                            int index = VWs.indexOf(vw);
                            processShuffleItem(P, B, vw, randoms[index], rPdValues[index]);
                        })
                    ).get();
                }
                else{
                    for (int i = 0; i < size; i++) {
                        processShuffleItem(P, B, VWs.get(i), randoms[i], rPdValues[i]);
                    }
                }
            } catch (Exception e) {
                // Fallback to sequential processing
                for (int i = 0; i < size; i++) {
                    processShuffleItem(P, B, VWs.get(i), randoms[i], rPdValues[i]);
                }
            } finally {
                customPool.shutdown();
            }
        } else {
            // Sequential processing for small datasets
            for (int i = 0; i < size; i++) {
                processShuffleItem(P, B, VWs.get(i), randoms[i], rPdValues[i]);
            }
        }
        
        // Shuffle the list order for additional security
        Collections.shuffle(VWs, new SecureRandom());
        
        return VWs;
    }

    private static void processShuffleItem(PrimeCurve P, Point B, Point[] VW, BigInteger r, Point rPd) {
        Point V = VW[0];
        Point W = VW[1];
        
        // V' = V + rB = V + r*B
        Point rB = P.mul(B, r);
        VW[0] = P.sum(V, rB);
        
        // W' = W + rPd
        VW[1] = P.sum(W, rPd);
    }

    //test pass
    public static ArrayList<Point[]> ElGamalInitReencrypt(PrimeCurve P, Point B, ArrayList<Point[]> VWs)
    {
        int i = 0;
        for (Point[] VW:VWs)
        {
            Point newarr[] = new Point[3];
            newarr[0] = P.sub(B,B);
            newarr[1] = VW[1];
            newarr[2] = VW[0];
            VWs.set(i, newarr);
            i++;
        }
        return VWs;
    }
    //to be done
    public static ArrayList<Point[]> ElGamalReencrypt(PrimeCurve P, Point B, ArrayList<Point[]> VWs, Point Pd,BigInteger nD)
    {
        for (Point[] VW:VWs)
        {
            Point V = VW[0];
            Point W = VW[1];
            Point oldV = VW[2];
            BigInteger r = ECC.randomBigInteger();
            V = P.sum(P.mul(B, r),V);
            Point rPd = P.mul(Pd, r);
            W = P.sum(W, rPd);

            Point nDV = P.mul(oldV, nD);
            Point Pm = P.sub(W, nDV);
            BigInteger m = ECC.KoblitzDec(P, Pm);
            VW[0] = V;
            VW[1] = Pm;
            VW[2] = oldV;
        }
        return VWs;
    }

    // Prima fase dell'algoritmo ECDH, genera chiave privata nX e e chiave pubblica Px
    public static ECDHKey ECDHPhase1(PrimeCurve P, Point B, BigInteger n) {
        BigInteger nX = ECC.randomBigInteger().abs().mod(n);
        Point pX = P.mul(B, nX);
        ECDHKey key = new ECDHKey(nX, pX);
        return key;
    }

    // Seconda fase dell'algoritmo, genera il punto S in comune ai due utenti
    public static Point ECDHPhase2(PrimeCurve P, ECDHKey priv, Point pub) {
        BigInteger nX = priv.getPrivateKey();
        Point S = P.mul(pub, nX);
        return S;
    }

    // Firma digitale del messaggio m
    public static BigInteger[] ECDSASign(PrimeCurve P, Point B, BigInteger n, BigInteger m, ECDHKey key) {
        Point Q;
        BigInteger k, r, s;
        do {
            do {
                k = ECC.randomBigInteger().mod(n.subtract(BigInteger.valueOf(1))).add(BigInteger.ONE);
                Q = P.mul(B, k);
                r = Q.getX().mod(n);
            }
            while (r.compareTo(BigInteger.ZERO) == 0);
            BigInteger priv = key.getPrivateKey();
            BigInteger kinv = k.modInverse(n);
            s = r.multiply(priv).add(m).multiply(kinv).mod(n);
        }
        while (s.compareTo(BigInteger.ZERO) == 0);
        return new BigInteger[]{r, s};
    }

    public static Boolean ECDSAVerify(PrimeCurve P, Point B, BigInteger n, BigInteger[] sign, BigInteger m, ECDHKey key) {
        BigInteger r = sign[0];
        BigInteger s = sign[1];
        if (r.compareTo(BigInteger.ONE) < 0) return false;
        if (s.compareTo(BigInteger.ONE) < 0) return false;
        if (r.compareTo(n) >= 0) return false;
        if (s.compareTo(n) >= 0) return false;
        BigInteger w = s.modInverse(n);
        BigInteger u1 = m.multiply(w).mod(n);
        BigInteger u2 = r.multiply(w).mod(n);
        Point Pd = key.getPublicKey();
        Point Q = P.sum(P.mul(B, u1), P.mul(Pd, u2));
        if (Q.isInfinity()) return false;
        BigInteger v = Q.getX().mod(n);
        if (v.compareTo(r) != 0) return false;
        return true;
    }

    // Initialize random pool with pre-generated numbers
    private static void initializeRandomPool(BigInteger max) {
        synchronized (randomPoolLock) {
            if (randomPoolInitialized) return;
            
            int bitLength = max.bitLength();
            for (int i = 0; i < RANDOM_POOL_SIZE; i++) {
                BigInteger random;
                do {
                    random = new BigInteger(bitLength, secureRandom);
                } while (random.compareTo(max) >= 0 || random.equals(BigInteger.ZERO));
                randomPool[i] = random;
            }
            randomPoolIndex = 0;
            randomPoolInitialized = true;
        }
    }
    
    // Refill random pool when exhausted
    private static void refillRandomPool(BigInteger max) {
        synchronized (randomPoolLock) {
            int bitLength = max.bitLength();
            for (int i = 0; i < RANDOM_POOL_SIZE; i++) {
                BigInteger random;
                do {
                    random = new BigInteger(bitLength, secureRandom);
                } while (random.compareTo(max) >= 0 || random.equals(BigInteger.ZERO));
                randomPool[i] = random;
            }
            randomPoolIndex = 0;
        }
    }
    
    // Get next random number from pool
    private static BigInteger getNextRandomFromPool(BigInteger max) {
        synchronized (randomPoolLock) {
            if (!randomPoolInitialized) {
                initializeRandomPool(max);
            }
            
            if (randomPoolIndex >= RANDOM_POOL_SIZE) {
                refillRandomPool(max);
            }
            
            return randomPool[randomPoolIndex++];
        }
    }

    // Cryptographically secure random generation in proper range
    public static BigInteger randomBigInteger() {
        return randomBigInteger(CURVE_ORDER);
    }

    public static BigInteger randomBigInteger(BigInteger max) {
        // Use pool for CURVE_ORDER to optimize common case
        if (max.equals(CURVE_ORDER)) {
            return getNextRandomFromPool(max);
        }
        
        // Fallback to direct generation for other ranges
        BigInteger random;
        int bitLength = max.bitLength();
        
        do {
            random = new BigInteger(bitLength, secureRandom);
        } while (random.compareTo(max) >= 0 || random.equals(BigInteger.ZERO));
        
        return random;
    }

    // Pre-warm the random pool (call this at application startup)
    public static void preWarmRandomPool() {
        initializeRandomPool(CURVE_ORDER);
    }
    
    // Get random pool statistics
    public static String getRandomPoolStats() {
        synchronized (randomPoolLock) {
            int remaining = randomPoolInitialized ? (RANDOM_POOL_SIZE - randomPoolIndex) : 0;
            return String.format("Random Pool: %d/%d remaining, initialized: %b", 
                                remaining, RANDOM_POOL_SIZE, randomPoolInitialized);
        }
    }
    
    // Batch random generation for shuffle operations (optimized)
    public static BigInteger[] generateRandomBatch(int count, BigInteger max) {
        BigInteger[] randoms = new BigInteger[count];
        
        // Use pool if possible for better performance
        if (max.equals(CURVE_ORDER)) {
            for (int i = 0; i < count; i++) {
                randoms[i] = getNextRandomFromPool(max);
            }
        } else {
            // Fallback to direct generation
            int bitLength = max.bitLength();
            for (int i = 0; i < count; i++) {
                do {
                    randoms[i] = new BigInteger(bitLength, secureRandom);
                } while (randoms[i].compareTo(max) >= 0 || randoms[i].equals(BigInteger.ZERO));
            }
        }
        return randoms;
    }

    // Batch Koblitz encoding for multiple messages
    public static Point[] KoblitzEncBatch(PrimeCurve P, BigInteger[] messages) {
        Point[] results = new Point[messages.length];
        FinitePrimeField field = P.getP();
        Integer h = P.getH();
        
        // Process in batches to improve cache locality
        for (int idx = 0; idx < messages.length; idx++) {
            BigInteger m = messages[idx];
            Point cached = koblitzCache.get(m);
            
            if (cached != null) {
                results[idx] = cached;
                continue;
            }
            
            BigInteger x = m.multiply(BigInteger.valueOf(h));
            boolean found = false;
            
            for (int i = 0; i < h && !found; i++) {
                BigInteger currentX = field.mod(x.add(BigInteger.valueOf(i)));
                BigInteger x3 = field.mul(currentX, field.mul(currentX, currentX));
                BigInteger ax = field.mul(currentX, P.getA());
                BigInteger y2 = field.add(field.add(x3, ax), P.getB());
                
                if (field.isResidue(y2)) {
                    BigInteger y = field.sqrt(y2);
                    if (y != null) {
                        results[idx] = new Point(currentX, y, 0);
                        koblitzCache.put(m, results[idx]);
                        found = true;
                    }
                }
            }
            
            if (!found) {
                results[idx] = Point.INVALID;
            }
        }
        
        return results;
    }

    public static SecretShare[] split(BigInteger secret, int needed, int available, BigInteger prime, Random random)
    {
        BigInteger[] coeff = new BigInteger[needed];
        coeff[0] = secret;
        for (int i = 1; i < needed; i++)
        {
            BigInteger r;
            while (true)
            {
                r = new BigInteger(prime.bitLength(), random);
                if (r.compareTo(BigInteger.ZERO) > 0 && r.compareTo(prime) < 0)
                {
                    break;
                }
            }
            coeff[i] = r;
        }

        SecretShare[] shares = new SecretShare[available];
        for (int x = 1; x <= available; x++)
        {
            BigInteger accum = secret;

            for (int exp = 1; exp < needed; exp++)
            {
                accum = accum.add(coeff[exp].multiply(BigInteger.valueOf(x).pow(exp).mod(prime))).mod(prime);
            }
            shares[x - 1] = new SecretShare(x, accum);
            //System.out.println("Share " + shares[x - 1]);
        }
        return shares;
    }

    public static BigInteger combine(SecretShare[] shares,BigInteger prime)
    {
        BigInteger accum = BigInteger.ZERO;

        for(int formula = 0; formula < shares.length; formula++)
        {
            BigInteger numerator = BigInteger.ONE;
            BigInteger denominator = BigInteger.ONE;

            for(int count = 0; count < shares.length; count++)
            {
                if(formula == count)
                    continue; // If not the same value

                int startposition = shares[formula].getNumber();
                int nextposition = shares[count].getNumber();

                numerator = numerator.multiply(BigInteger.valueOf(nextposition).negate()).mod(prime); // (numerator * -nextposition) % prime;
                denominator = denominator.multiply(BigInteger.valueOf(startposition - nextposition)).mod(prime); // (denominator * (startposition - nextposition)) % prime;
            }
            BigInteger value = shares[formula].getShare();
            BigInteger tmp = value.multiply(numerator).multiply(denominator.modInverse(prime));
            accum = prime.add(accum).add(tmp).mod(prime); //  (prime + accum + (value * numerator * modInverse(denominator))) % prime;
        }

        //System.out.println("The secret is: " + accum + "\n");

        return accum;
    }
    public static BigInteger getPartpri(SecretShare share,BigInteger prime,int index,int len)
    {
        BigInteger accum = BigInteger.ZERO;
        int formula = index;
        BigInteger numerator = BigInteger.ONE;
        BigInteger denominator = BigInteger.ONE;
        for(int count = 0; count < len; count++)
        {
            if(formula == count)
                continue; // If not the same value

            int startposition = index+1;
            int nextposition = count+1;

            numerator = numerator.multiply(BigInteger.valueOf(nextposition).negate()).mod(prime); // (numerator * -nextposition) % prime;
            denominator = denominator.multiply(BigInteger.valueOf(startposition - nextposition)).mod(prime); // (denominator * (startposition - nextposition)) % prime;
        }
        BigInteger value = share.getShare();
        BigInteger tmp = value.multiply(numerator).multiply(denominator.modInverse(prime));
        accum = prime.add(accum).add(tmp).mod(prime); //  (prime + accum + (value * numerator * modInverse(denominator))) % prime;
        //System.out.println("The secret is: " + accum + "\n");
        return accum;
    }
}
