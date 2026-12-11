import { describe, expect, test } from "bun:test";
import { HttpError, validatedHost, validatedInterval, validatedPortList, validatedSubnet, validatedTimeout } from "../src/server/routes/http";

function expect400(fn: () => unknown): void {
    try {
        fn();
        throw new Error("expected a bad_request rejection");
    } catch (error) {
        expect(error).toBeInstanceOf(HttpError);
        expect((error as HttpError).status).toBe(400);
        expect((error as HttpError).code).toBe("bad_request");
    }
}

describe("validatedSubnet", () => {
    test("accepts well-formed IPv4 CIDR", () => {
        expect(validatedSubnet("192.168.1.0/24")).toBe("192.168.1.0/24");
        expect(validatedSubnet(" 10.0.0.0/8 ")).toBe("10.0.0.0/8"); // trimmed
    });

    test("rejects anything that is not strict CIDR — including shell metacharacters", () => {
        for (const bad of ["not-a-cidr", "", "192.168.1", "/24", "192.168.1.0/", "192.168.1.0/24; rm -rf /", "  ", "192.168.1.0/255"]) {
            expect400(() => validatedSubnet(bad));
        }
    });

    test("rejects non-strings outright", () => {
        for (const bad of [null, undefined, 42, ["192.168.1.0/24"], {}]) {
            expect400(() => validatedSubnet(bad));
        }
    });
});

describe("validatedPortList", () => {
    test("parses and de-duplicates a comma-separated list", () => {
        expect(validatedPortList("80,443")).toEqual([80, 443]);
        expect(validatedPortList("22, 22 ,  8080")).toEqual([22, 8080]);
    });

    test("rejects non-numeric, out-of-range and oversized lists", () => {
        expect400(() => validatedPortList(""));
        expect400(() => validatedPortList("abc"));
        expect400(() => validatedPortList("80,abc"));
        expect400(() => validatedPortList("0"));
        expect400(() => validatedPortList("70000"));
        expect400(() => validatedPortList(Array.from({ length: 65 }, (_, i) => String(1 + i)).join(",")));
    });

    test("exactly 64 unique ports is allowed", () => {
        const list = Array.from({ length: 64 }, (_, i) => String(i + 1));
        expect(validatedPortList(list.join(","))).toHaveLength(64);
    });
});

describe("validatedTimeout / validatedInterval", () => {
    test("timeouts accept the documented range and use the fallback", () => {
        expect(validatedTimeout(undefined)).toBe(1);
        expect(validatedTimeout(null)).toBe(1);
        expect(validatedTimeout(0.05)).toBe(0.05);
        expect(validatedTimeout(60)).toBe(60);
    });

    test("timeouts reject outside the range", () => {
        expect400(() => validatedTimeout(0.04));
        expect400(() => validatedTimeout(61));
        expect400(() => validatedTimeout("1"));
    });

    test("intervals use the same strict shape with their own bounds", () => {
        expect(validatedInterval(undefined)).toBe(30);
        expect(validatedInterval(0.5)).toBe(0.5);
        expect(validatedInterval(3600)).toBe(3600);
        expect400(() => validatedInterval(0.4));
        expect400(() => validatedInterval(3601));
    });
});

describe("validatedHost", () => {
    test("accepts IPs and DNS-safe hostnames", () => {
        expect(validatedHost("192.168.1.5")).toBe("192.168.1.5");
        expect(validatedHost("router.local")).toBe("router.local");
        expect(validatedHost("  example.com  ")).toBe("example.com");
    });

    test("rejects shell metacharacters and empty input", () => {
        for (const bad of ["", "   ", "10.0.0.1; echo pwned", "$(whoami)", "host|pipe", "a b", "ho$st"]) {
            expect400(() => validatedHost(bad));
        }
    });
});
