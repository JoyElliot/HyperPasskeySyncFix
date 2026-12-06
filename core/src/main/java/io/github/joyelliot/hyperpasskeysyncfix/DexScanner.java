package io.github.joyelliot.hyperpasskeysyncfix;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Lightweight, zero-dependency DEX bytecode scanner for locating obfuscated classes and methods
 * across APK versions using stable string constants, superclasses, and method descriptors.
 */
final class DexScanner {
    record MethodRef(String className, String methodName, String descriptor, int accessFlags) {}

    record Query(
            String key,
            String[] requiredStrings,
            String requiredDescriptor,
            String requiredReturnType,
            String requiredParamPrefix,
            boolean requireStatic,
            boolean requireNonStatic,
            String requiredSuperclass,
            String requiredClassDescriptor
    ) {
        static Query byStrings(String key, String descriptor, boolean requireStatic, String... strings) {
            return new Query(key, strings, descriptor, null, null, requireStatic, false, null, null);
        }

        static Query byStringsReturn(String key, String paramPrefix, String returnType,
                                     boolean requireStatic, String... strings) {
            return new Query(key, strings, null, returnType, paramPrefix, requireStatic, false, null, null);
        }

        static Query byStringsAnyReturn(String key, String paramPrefix, boolean requireStatic, String... strings) {
            return new Query(key, strings, null, null, paramPrefix, requireStatic, false, null, null);
        }
    }

    record ScanResult(
            Map<String, List<MethodRef>> matchedMethods,
            Map<String, List<String>> subclassesBySuper,
            List<String> binderClassesWithParamCtor
    ) {}

    private static final int ACC_STATIC = 0x0008;

    // Dalvik opcode instruction widths in 16-bit code units (Android DEX spec, opcodes 0x00..0xff).
    private static final byte[] OPCODE_UNITS = new byte[256];

    static {
        Arrays.fill(OPCODE_UNITS, (byte) 1);
        // move/from16, move-wide/from16, move-object/from16
        OPCODE_UNITS[0x02] = 2; OPCODE_UNITS[0x05] = 2; OPCODE_UNITS[0x08] = 2;
        // move/16, move-wide/16, move-object/16
        OPCODE_UNITS[0x03] = 3; OPCODE_UNITS[0x06] = 3; OPCODE_UNITS[0x09] = 3;
        // const/16, const, const/high16, const-wide/16, const-wide/32, const-wide, const-wide/high16
        OPCODE_UNITS[0x13] = 2; OPCODE_UNITS[0x14] = 3; OPCODE_UNITS[0x15] = 2;
        OPCODE_UNITS[0x16] = 2; OPCODE_UNITS[0x17] = 3; OPCODE_UNITS[0x18] = 5; OPCODE_UNITS[0x19] = 2;
        // const-string, const-string/jumbo, const-class
        OPCODE_UNITS[0x1a] = 2; OPCODE_UNITS[0x1b] = 3; OPCODE_UNITS[0x1c] = 2;
        // check-cast, instance-of, new-instance, new-array
        OPCODE_UNITS[0x1f] = 2; OPCODE_UNITS[0x20] = 2; OPCODE_UNITS[0x22] = 2; OPCODE_UNITS[0x23] = 2;
        // filled-new-array, filled-new-array/range, fill-array-data
        OPCODE_UNITS[0x24] = 3; OPCODE_UNITS[0x25] = 3; OPCODE_UNITS[0x26] = 3;
        // goto/16, goto/32, packed-switch, sparse-switch
        OPCODE_UNITS[0x29] = 2; OPCODE_UNITS[0x2a] = 3; OPCODE_UNITS[0x2b] = 3; OPCODE_UNITS[0x2c] = 3;
        // cmp (0x2d..0x31), if-test (0x32..0x37), if-testz (0x38..0x3d)
        for (int op = 0x2d; op <= 0x3d; op++) OPCODE_UNITS[op] = 2;
        // aget/aput (0x44..0x51), iget/iput (0x52..0x5f), sget/sput (0x60..0x6d)
        for (int op = 0x44; op <= 0x6d; op++) OPCODE_UNITS[op] = 2;
        // invoke-* (0x6e..0x72), invoke-*/range (0x74..0x78)
        for (int op = 0x6e; op <= 0x72; op++) OPCODE_UNITS[op] = 3;
        for (int op = 0x74; op <= 0x78; op++) OPCODE_UNITS[op] = 3;
        // binop (0x90..0xaf), binop/lit16 (0xd0..0xd7), binop/lit8 (0xd8..0xe2)
        for (int op = 0x90; op <= 0xaf; op++) OPCODE_UNITS[op] = 2;
        for (int op = 0xd0; op <= 0xe2; op++) OPCODE_UNITS[op] = 2;
        // invoke-polymorphic (0xfa..0xfb), invoke-custom (0xfc..0xfd), const-method-* (0xfe..0xff)
        OPCODE_UNITS[0xfa] = 4; OPCODE_UNITS[0xfb] = 4;
        OPCODE_UNITS[0xfc] = 3; OPCODE_UNITS[0xfd] = 3;
        OPCODE_UNITS[0xfe] = 2; OPCODE_UNITS[0xff] = 2;
    }

    private DexScanner() {}

    static ScanResult scanApk(File apkFile, List<Query> queries, List<String> wantedSuperclasses,
                              String binderCtorParamDescriptor) throws IOException {
        // Assign each distinct target string a bit index (max 63 distinct strings).
        ArrayList<String> distinctStrings = new ArrayList<>();
        HashMap<String, Integer> stringBit = new HashMap<>();
        long[] queryMasks = new long[queries.size()];
        for (int i = 0; i < queries.size(); i++) {
            long mask = 0L;
            for (String s : queries.get(i).requiredStrings()) {
                Integer bit = stringBit.get(s);
                if (bit == null) {
                    bit = distinctStrings.size();
                    if (bit >= 63) {
                        throw new IllegalArgumentException("Too many distinct query strings");
                    }
                    distinctStrings.add(s);
                    stringBit.put(s, bit);
                }
                mask |= (1L << bit);
            }
            queryMasks[i] = mask;
        }
        byte[][] stringBytes = new byte[distinctStrings.size()][];
        for (int i = 0; i < distinctStrings.size(); i++) {
            stringBytes[i] = distinctStrings.get(i).getBytes(StandardCharsets.UTF_8);
        }

        HashMap<String, List<MethodRef>> matched = new HashMap<>();
        for (Query q : queries) {
            matched.put(q.key(), new ArrayList<>());
        }
        HashMap<String, List<String>> subclasses = new HashMap<>();
        for (String sup : wantedSuperclasses) {
            subclasses.put(sup, new ArrayList<>());
        }
        ArrayList<String> binderMatches = new ArrayList<>();

        try (ZipFile zip = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (!entry.isDirectory() && name.startsWith("classes") && name.endsWith(".dex")
                        && name.indexOf('/') < 0) {
                    byte[] dex = readEntry(zip, entry);
                    scanDex(dex, queries, queryMasks, stringBytes, wantedSuperclasses,
                            binderCtorParamDescriptor, matched, subclasses, binderMatches);
                }
            }
        }
        return new ScanResult(matched, subclasses, binderMatches);
    }

    private static void scanDex(byte[] dex,
                                List<Query> queries,
                                long[] queryMasks,
                                byte[][] stringBytes,
                                List<String> wantedSuperclasses,
                                String binderCtorParamDescriptor,
                                Map<String, List<MethodRef>> matched,
                                Map<String, List<String>> subclasses,
                                List<String> binderMatches) {
        if (dex.length < 0x70 || dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x' || dex[3] != '\n') {
            return;
        }
        int strIdsSize = readI32(dex, 0x38);
        int strIdsOff = readI32(dex, 0x3c);
        int typeIdsSize = readI32(dex, 0x40);
        int typeIdsOff = readI32(dex, 0x44);
        int protoIdsOff = readI32(dex, 0x4c);
        int methodIdsOff = readI32(dex, 0x5c);
        int classDefsSize = readI32(dex, 0x60);
        int classDefsOff = readI32(dex, 0x64);

        // Locate all query strings via binary search in the sorted string_ids table.
        HashMap<Integer, Long> strIdxToBit = new HashMap<>();
        long presentMask = 0L;
        for (int i = 0; i < stringBytes.length; i++) {
            int idx = binarySearchString(dex, strIdsSize, strIdsOff, stringBytes[i]);
            if (idx >= 0) {
                long bit = 1L << i;
                strIdxToBit.put(idx, bit);
                presentMask |= bit;
            }
        }

        // Determine which queries are even satisfiable in this DEX.
        boolean anyQueryActive = false;
        boolean[] queryActive = new boolean[queries.size()];
        for (int i = 0; i < queries.size(); i++) {
            long req = queryMasks[i];
            if (req != 0L && (presentMask & req) == req) {
                queryActive[i] = true;
                anyQueryActive = true;
            }
        }

        // Resolve wanted superclass type indices in this DEX.
        HashMap<Integer, String> wantedSuperTypeIdx = new HashMap<>();
        for (String sup : wantedSuperclasses) {
            int typeIdx = findTypeIndex(dex, strIdsSize, strIdsOff, typeIdsSize, typeIdsOff, sup);
            if (typeIdx >= 0) {
                wantedSuperTypeIdx.put(typeIdx, sup);
            }
        }
        int binderSuperIdx = binderCtorParamDescriptor == null ? -1
                : findTypeIndex(dex, strIdsSize, strIdsOff, typeIdsSize, typeIdsOff, "Landroid/os/Binder;");
        int binderCtorParamTypeIdx = binderCtorParamDescriptor == null ? -1
                : findTypeIndex(dex, strIdsSize, strIdsOff, typeIdsSize, typeIdsOff, binderCtorParamDescriptor);
        boolean checkBinderCtor = binderSuperIdx >= 0 && binderCtorParamTypeIdx >= 0;

        if (!anyQueryActive && wantedSuperTypeIdx.isEmpty() && !checkBinderCtor) {
            return;
        }

        int[] pos = new int[1];
        for (int c = 0; c < classDefsSize; c++) {
            int defOff = classDefsOff + c * 32;
            int classIdx = readI32(dex, defOff);
            int superIdx = readI32(dex, defOff + 8);
            int classDataOff = readI32(dex, defOff + 24);

            String matchedSuper = wantedSuperTypeIdx.get(superIdx);
            boolean isBinderCandidate = checkBinderCtor && superIdx == binderSuperIdx;
            if (matchedSuper != null) {
                String clsName = descriptorToClassName(typeDescriptor(dex, strIdsOff, typeIdsOff, classIdx));
                subclasses.get(matchedSuper).add(clsName);
            }

            if (classDataOff == 0 || (!anyQueryActive && !isBinderCandidate)) {
                continue;
            }

            pos[0] = classDataOff;
            int staticFieldsSize = readUleb128(dex, pos);
            int instanceFieldsSize = readUleb128(dex, pos);
            int directMethodsSize = readUleb128(dex, pos);
            int virtualMethodsSize = readUleb128(dex, pos);

            // Skip field definitions.
            for (int f = 0; f < staticFieldsSize + instanceFieldsSize; f++) {
                readUleb128(dex, pos); // field_idx_diff
                readUleb128(dex, pos); // access_flags
            }

            String classDesc = null;
            String className = null;

            for (int list = 0; list < 2; list++) {
                int count = list == 0 ? directMethodsSize : virtualMethodsSize;
                int methodIdx = 0;
                for (int m = 0; m < count; m++) {
                    methodIdx += readUleb128(dex, pos);
                    int accessFlags = readUleb128(dex, pos);
                    int codeOff = readUleb128(dex, pos);

                    if (isBinderCandidate && list == 0) {
                        int mOff = methodIdsOff + methodIdx * 8;
                        int nameIdx = readI32(dex, mOff + 4);
                        if (stringEqualsAscii(dex, strIdsOff, nameIdx, "<init>")) {
                            int protoIdx = readU16(dex, mOff + 2);
                            if (protoHasSingleParamType(dex, protoIdsOff, protoIdx, binderCtorParamTypeIdx)) {
                                if (classDesc == null) {
                                    classDesc = typeDescriptor(dex, strIdsOff, typeIdsOff, classIdx);
                                    className = descriptorToClassName(classDesc);
                                }
                                binderMatches.add(className);
                                isBinderCandidate = false;
                            }
                        }
                    }

                    if (!anyQueryActive || codeOff == 0) {
                        continue;
                    }

                    long foundMask = scanCodeStrings(dex, codeOff, strIdxToBit);
                    if (foundMask == 0L) {
                        continue;
                    }

                    for (int q = 0; q < queries.size(); q++) {
                        if (!queryActive[q]) continue;
                        if ((foundMask & queryMasks[q]) != queryMasks[q]) continue;
                        Query query = queries.get(q);
                        boolean isStatic = (accessFlags & ACC_STATIC) != 0;
                        if (query.requireStatic() && !isStatic) continue;
                        if (query.requireNonStatic() && isStatic) continue;

                        if (classDesc == null) {
                            classDesc = typeDescriptor(dex, strIdsOff, typeIdsOff, classIdx);
                            className = descriptorToClassName(classDesc);
                        }
                        if (query.requiredClassDescriptor() != null && !query.requiredClassDescriptor().equals(classDesc)) {
                            continue;
                        }
                        if (query.requiredSuperclass() != null) {
                            String supDesc = superIdx == -1 ? null : typeDescriptor(dex, strIdsOff, typeIdsOff, superIdx);
                            if (!query.requiredSuperclass().equals(supDesc)) continue;
                        }

                        int mOff = methodIdsOff + methodIdx * 8;
                        int protoIdx = readU16(dex, mOff + 2);
                        String protoDesc = protoDescriptor(dex, strIdsOff, typeIdsOff, protoIdsOff, protoIdx);
                        if (!matchesProto(query, protoDesc)) {
                            continue;
                        }
                        String methodName = readString(dex, strIdsOff, readI32(dex, mOff + 4));
                        matched.get(query.key()).add(new MethodRef(className, methodName, protoDesc, accessFlags));
                    }
                }
            }
        }
    }

    private static boolean matchesProto(Query query, String proto) {
        if (query.requiredDescriptor() != null && !query.requiredDescriptor().equals(proto)) {
            return false;
        }
        if (query.requiredParamPrefix() != null && !proto.startsWith(query.requiredParamPrefix())) {
            return false;
        }
        if (query.requiredReturnType() != null) {
            int close = proto.indexOf(')');
            if (close < 0 || !proto.regionMatches(close + 1, query.requiredReturnType(), 0,
                    query.requiredReturnType().length())
                    || proto.length() != close + 1 + query.requiredReturnType().length()) {
                return false;
            }
        }
        return true;
    }

    private static long scanCodeStrings(byte[] dex, int codeOff, HashMap<Integer, Long> strIdxToBit) {
        int insnsSize = readI32(dex, codeOff + 12);
        int base = codeOff + 16;
        if (insnsSize <= 0 || base + insnsSize * 2 > dex.length) {
            return 0L;
        }
        long mask = 0L;
        int pc = 0;
        while (pc < insnsSize) {
            int unit = readU16(dex, base + pc * 2);
            int op = unit & 0xff;
            if (op == 0x00) {
                int ident = unit >>> 8;
                if (ident == 0x01 && pc + 1 < insnsSize) {
                    int size = readU16(dex, base + (pc + 1) * 2);
                    pc += size * 2 + 4;
                } else if (ident == 0x02 && pc + 1 < insnsSize) {
                    int size = readU16(dex, base + (pc + 1) * 2);
                    pc += size * 4 + 2;
                } else if (ident == 0x03 && pc + 3 < insnsSize) {
                    int width = readU16(dex, base + (pc + 1) * 2);
                    int count = readI32(dex, base + (pc + 2) * 2);
                    pc += (int) (((long) count * width + 1L) / 2L) + 4;
                } else {
                    pc += 1;
                }
                continue;
            }
            if (op == 0x1a && pc + 1 < insnsSize) {
                Long bit = strIdxToBit.get(readU16(dex, base + (pc + 1) * 2));
                if (bit != null) {
                    mask |= bit;
                }
                pc += 2;
                continue;
            }
            if (op == 0x1b && pc + 2 < insnsSize) {
                Long bit = strIdxToBit.get(readI32(dex, base + (pc + 1) * 2));
                if (bit != null) {
                    mask |= bit;
                }
                pc += 3;
                continue;
            }
            int step = OPCODE_UNITS[op];
            if (step <= 0) {
                break;
            }
            pc += step;
        }
        return mask;
    }

    private static int findTypeIndex(byte[] dex, int strIdsSize, int strIdsOff,
                                     int typeIdsSize, int typeIdsOff, String descriptor) {
        int strIdx = binarySearchString(dex, strIdsSize, strIdsOff, descriptor.getBytes(StandardCharsets.UTF_8));
        if (strIdx < 0) return -1;
        // type_ids are sorted by descriptor_idx (strictly ascending).
        int lo = 0;
        int hi = typeIdsSize - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int val = readI32(dex, typeIdsOff + mid * 4);
            if (val < strIdx) lo = mid + 1;
            else if (val > strIdx) hi = mid - 1;
            else return mid;
        }
        return -1;
    }

    private static int binarySearchString(byte[] dex, int strIdsSize, int strIdsOff, byte[] targetAscii) {
        int lo = 0;
        int hi = strIdsSize - 1;
        int[] pos = new int[1];
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int cmp = compareDexStringAscii(dex, strIdsOff, mid, targetAscii, pos);
            if (cmp < 0) lo = mid + 1;
            else if (cmp > 0) hi = mid - 1;
            else return mid;
        }
        return -1;
    }

    private static int compareDexStringAscii(byte[] dex, int strIdsOff, int strIdx, byte[] target, int[] pos) {
        pos[0] = readI32(dex, strIdsOff + strIdx * 4);
        readUleb128(dex, pos); // skip utf16_size
        int p = pos[0];
        for (byte tb : target) {
            int db = dex[p++] & 0xff;
            if (db == 0) return -1;
            int t = tb & 0xff;
            if (db != t) return db - t;
        }
        return (dex[p] & 0xff) == 0 ? 0 : 1;
    }

    private static boolean stringEqualsAscii(byte[] dex, int strIdsOff, int strIdx, String ascii) {
        int[] pos = {readI32(dex, strIdsOff + strIdx * 4)};
        readUleb128(dex, pos);
        int p = pos[0];
        for (int i = 0; i < ascii.length(); i++) {
            int db = dex[p++] & 0xff;
            if (db != ascii.charAt(i)) return false;
        }
        return dex[p] == 0;
    }

    private static boolean protoHasSingleParamType(byte[] dex, int protoIdsOff, int protoIdx, int wantedTypeIdx) {
        int paramsOff = readI32(dex, protoIdsOff + protoIdx * 12 + 8);
        if (paramsOff == 0) return false;
        int size = readI32(dex, paramsOff);
        return size == 1 && readU16(dex, paramsOff + 4) == wantedTypeIdx;
    }

    private static String typeDescriptor(byte[] dex, int strIdsOff, int typeIdsOff, int typeIdx) {
        return readString(dex, strIdsOff, readI32(dex, typeIdsOff + typeIdx * 4));
    }

    private static String protoDescriptor(byte[] dex, int strIdsOff, int typeIdsOff, int protoIdsOff, int protoIdx) {
        int pOff = protoIdsOff + protoIdx * 12;
        int retTypeIdx = readI32(dex, pOff + 4);
        int paramsOff = readI32(dex, pOff + 8);
        StringBuilder sb = new StringBuilder(32);
        sb.append('(');
        if (paramsOff != 0) {
            int count = readI32(dex, paramsOff);
            for (int i = 0; i < count; i++) {
                int tIdx = readU16(dex, paramsOff + 4 + i * 2);
                sb.append(typeDescriptor(dex, strIdsOff, typeIdsOff, tIdx));
            }
        }
        sb.append(')');
        sb.append(typeDescriptor(dex, strIdsOff, typeIdsOff, retTypeIdx));
        return sb.toString();
    }

    private static String readString(byte[] dex, int strIdsOff, int strIdx) {
        int[] pos = {readI32(dex, strIdsOff + strIdx * 4)};
        readUleb128(dex, pos);
        int start = pos[0];
        int end = start;
        while (end < dex.length && dex[end] != 0) {
            end++;
        }
        return new String(dex, start, end - start, StandardCharsets.UTF_8);
    }

    static String descriptorToClassName(String descriptor) {
        if (descriptor.length() >= 2 && descriptor.charAt(0) == 'L'
                && descriptor.charAt(descriptor.length() - 1) == ';') {
            return descriptor.substring(1, descriptor.length() - 1).replace('/', '.');
        }
        return descriptor;
    }

    private static int readUleb128(byte[] data, int[] pos) {
        int result = 0;
        int shift = 0;
        int p = pos[0];
        while (true) {
            int b = data[p++] & 0xff;
            result |= (b & 0x7f) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
        }
        pos[0] = p;
        return result;
    }

    private static int readU16(byte[] data, int off) {
        return (data[off] & 0xff) | ((data[off + 1] & 0xff) << 8);
    }

    private static int readI32(byte[] data, int off) {
        return (data[off] & 0xff)
                | ((data[off + 1] & 0xff) << 8)
                | ((data[off + 2] & 0xff) << 16)
                | ((data[off + 3] & 0xff) << 24);
    }

    private static byte[] readEntry(ZipFile zip, ZipEntry entry) throws IOException {
        long size = entry.getSize();
        try (InputStream in = zip.getInputStream(entry)) {
            if (size > 0 && size <= Integer.MAX_VALUE) {
                byte[] buf = new byte[(int) size];
                int offset = 0;
                while (offset < buf.length) {
                    int n = in.read(buf, offset, buf.length - offset);
                    if (n < 0) break;
                    offset += n;
                }
                return offset == buf.length ? buf : Arrays.copyOf(buf, offset);
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] chunk = new byte[16384];
            int n;
            while ((n = in.read(chunk)) >= 0) {
                out.write(chunk, 0, n);
            }
            return out.toByteArray();
        }
    }
}
