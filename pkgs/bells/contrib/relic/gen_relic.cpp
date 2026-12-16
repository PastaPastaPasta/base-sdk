//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

// The BLS24-509 corpus program over RELIC.

#include "hex.hpp"

#include <nlohmann/json.hpp>
#include <relic.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

static_assert(RLC_ALLOC == RLC_AUTO, "RELIC values must be plain structs");

namespace {
//! The flags of a compressed point, of section 5 of
//! draft-irtf-cfrg-pairing-friendly-curves-16.
constexpr uint8_t kCompressed = 0x80;
constexpr uint8_t kInfinity = 0x40;
constexpr uint8_t kSign = 0x20;

using corpus::Bytes;
using corpus::Hex;
using corpus::Unhex;
using Json = nlohmann::ordered_json;

/**
 * Throws @p what unless @p ok holds and RELIC raised no error.
 *
 * @param[in] ok    Condition that must hold.
 * @param[in] what  Message of the exception.
 */
void Require(bool ok, const char* what)
{
  if (err_get_code() != RLC_OK || !ok) {
    throw std::runtime_error(what);
  }
}

Bytes Ascii(std::string_view text)
{
  return {text.begin(), text.end()};
}

/** The curve and the inputs, as `gen_bls24_curve.py` derives them. */
struct Derived {
  Json curve;
  Json inputs;
};

/** @return The derivation, which the program reads once at its start. */
Derived& Source()
{
  static Derived source;
  return source;
}

/**
 * @param[in] path  File of JSON with comments.
 *
 * @return The document of the file.
 */
Json Read(const char* path)
{
  std::ifstream in(path);
  if (!in) {
    throw std::runtime_error(std::string("cannot read ") + path);
  }
  return Json::parse(in, nullptr, true, true);
}

std::string Text(const Json& value)
{
  return value.get<std::string>();
}

/** @return The bytes of a coordinate. */
size_t FpSize()
{
  return Source().curve.at("fp_bytes").get<size_t>();
}

struct Int;

const Int& Order();

/** An integer of RELIC, whose arithmetic is modulo the group order. */
struct Int {
  bn_t v{};

  Int()
  {
    bn_new(v);
    bn_zero(v);
  }
  explicit Int(std::string_view hex)
      : Int()
  {
    bn_read_str(v, hex.data(), hex.size(), 16);
    Require(true, "unreadable integer");
  }

  Int operator+(const Int& b) const
  {
    Int out;
    bn_add(out.v, v, b.v);
    bn_mod(out.v, out.v, Order().v);
    return out;
  }

  Int operator-(const Int& b) const
  {
    Int out;
    bn_add(out.v, v, Order().v);
    bn_sub(out.v, out.v, b.v);
    bn_mod(out.v, out.v, Order().v);
    return out;
  }

  Int operator*(const Int& b) const
  {
    Int out;
    bn_mul(out.v, v, b.v);
    bn_mod(out.v, out.v, Order().v);
    return out;
  }

  bool operator==(const Int& b) const
  {
    return bn_cmp(v, b.v) == RLC_EQ;
  }

  [[nodiscard]] Int Inverse() const
  {
    Int out;
    bn_mod_inv(out.v, v, Order().v);
    return out;
  }
};

/** A point of G1, kept in affine coordinates. */
struct G1 {
  ep_t v{};

  G1()
  {
    ep_set_infty(v);
  }

  G1 operator*(const Int& k) const
  {
    G1 out;
    ep_mul(out.v, v, k.v);
    ep_norm(out.v, out.v);
    return out;
  }

  G1 operator+(const G1& b) const
  {
    G1 out;
    ep_add(out.v, v, b.v);
    ep_norm(out.v, out.v);
    return out;
  }

  bool operator==(const G1& b) const
  {
    return ep_cmp(v, b.v) == RLC_EQ;
  }
};

/** A point of G2, kept in affine coordinates. */
struct G2 {
  ep4_t v{};

  G2()
  {
    ep4_set_infty(v);
  }

  G2 operator*(const Int& k) const
  {
    G2 out;
    ep4_mul(out.v, v, k.v);
    ep4_norm(out.v, out.v);
    return out;
  }
};

/** An element of the target group. */
struct Gt {
  fp24_t v{};

  Gt()
  {
    fp24_set_dig(v, 1);
  }

  Gt operator*(const Gt& b) const
  {
    Gt out;
    fp24_mul(out.v, v, b.v);
    return out;
  }

  bool operator==(const Gt& b) const
  {
    return fp24_cmp(v, b.v) == RLC_EQ;
  }

  [[nodiscard]] Gt Pow(const Int& k) const
  {
    Gt out;
    fp24_exp(out.v, v, k.v);
    return out;
  }
};

const Int& Order()
{
  static const Int order = [] {
    Int r;
    ep_curve_get_ord(r.v);
    return r;
  }();
  return order;
}

/**
 * @param[in] hex  Number in hex.
 *
 * @return The number.
 */
Int Number(const Json& hex)
{
  return Int(Text(hex));
}

Int One()
{
  Int out;
  bn_set_dig(out.v, 1);
  return out;
}

/**
 * @param[out] out  Element to set.
 * @param[in]  hex  Its value in hex, below the prime.
 */
void ReadFp(fp_t out, const Json& hex)
{
  const std::string text = Text(hex);
  fp_read_str(out, text.data(), text.size(), 16);
}

/**
 * @param[out] out           Element to set.
 * @param[in]  coefficients  c0 to c3 of (c0 + c1 u) + (c2 + c3 u) v, in hex.
 */
void ReadFp4(fp4_t out, const Json& coefficients)
{
  for (size_t i = 0; i < 4; ++i) {
    ReadFp(out[i / 2][i % 2], coefficients.at(i));
  }
}

/**
 * @param[in] row    Row of the inputs.
 * @param[in] field  Name of an input of the row.
 * @param[in] key    Key of the row, the input in hex where the row omits it.
 *
 * @return The input, from @p row or else from @p key.
 */
Json Input(const Json& row, const char* field, const std::string& key)
{
  return row.contains(field) ? row.at(field) : Json(key);
}

/**
 * @param[in] hex     Coefficients in hex, c0 first, all of one width.
 * @param[in] degree  Count of the coefficients.
 *
 * @return Each coefficient of @p hex.
 */
Json Coefficients(const std::string& hex, size_t degree)
{
  Json out = Json::array();
  const size_t width = hex.size() / degree;
  for (size_t i = 0; i < degree; ++i) {
    out.push_back(hex.substr(i * width, width));
  }
  return out;
}

G1 Generator1()
{
  G1 out;
  ep_curve_get_gen(out.v);
  ep_norm(out.v, out.v);
  return out;
}

/** @return The generator of G2 of the curve, where RELIC sets another. */
G2 Generator2()
{
  G2 out;
  const Json& g2 = Source().curve.at("g2");
  ReadFp4(out.v->x, g2.at(0));
  ReadFp4(out.v->y, g2.at(1));
  fp4_set_dig(out.v->z, 1);
  out.v->coord = EC_AFFIN;
  Require(ep4_on_curve(out.v) == 1, "the generator of G2 is off the twist");
  return out;
}

G1 Hash(const Bytes& msg, std::string_view dst)
{
  G1 out;
  const Bytes tag = Ascii(dst);
  ep_map_dst(out.v, msg.data(), msg.size(), tag.data(), tag.size());
  ep_norm(out.v, out.v);
  return out;
}

Gt Pairing(const G1& a, const G2& b)
{
  Gt out;
  pp_map_k24(out.v, a.v, b.v);
  return out;
}

/**
 * The affine formulas hold at the points of order 2 and 6, where the
 * projective ones fail.
 *
 * @param[in] p  Point to check.
 *
 * @return Whether r times @p p is the point at infinity.
 */
bool InSubgroup(const G1& p)
{
  G1 out;
  for (size_t i = bn_bits(Order().v); i-- > 0;) {
    ep_dbl_basic(out.v, out.v);
    if (bn_get_bit(Order().v, i) == 1) {
      ep_add_basic(out.v, out.v, p.v);
    }
  }
  return ep_is_infty(out.v) == 1;
}

bool InSubgroup(const G2& p)
{
  G2 out;
  for (size_t i = bn_bits(Order().v); i-- > 0;) {
    ep4_dbl_basic(out.v, out.v);
    if (bn_get_bit(Order().v, i) == 1) {
      ep4_add_basic(out.v, out.v, p.v);
    }
  }
  return ep4_is_infty(out.v) == 1;
}

Bytes ScalarBytes(const Int& k)
{
  Bytes out(Source().curve.at("fr_bytes").get<size_t>());
  bn_write_bin(out.data(), out.size(), k.v);
  return out;
}

Bytes FpBytes(const fp_t a)
{
  Int value;
  fp_prime_back(value.v, a);
  Bytes out(FpSize());
  bn_write_bin(out.data(), out.size(), value.v);
  return out;
}

/**
 * @param[in] a  Element of Fp4.
 *
 * @return The coefficients of @p a over the prime field, lowest index first.
 */
std::array<const dig_t*, 4> Coefficients(const fp4_t a)
{
  return {a[0][0], a[0][1], a[1][0], a[1][1]};
}

/**
 * @param[in] a  Element of the prime field.
 *
 * @return Whether @p a exceeds its negation, sign_GF_p of
 * draft-irtf-cfrg-pairing-friendly-curves-16.
 */
bool Larger(const fp_t a)
{
  fp_t negated{};
  fp_neg(negated, a);
  Int value;
  Int other;
  fp_prime_back(value.v, a);
  fp_prime_back(other.v, negated);
  return bn_cmp(value.v, other.v) == RLC_GT;
}

/**
 * @param[in] a  Element of Fp4.
 *
 * @return sign_GF_p^m of draft-irtf-cfrg-pairing-friendly-curves-16, decided by the top nonzero
 * coefficient.
 */
bool Larger(const fp4_t a)
{
  const auto coefficients = Coefficients(a);
  for (size_t i = coefficients.size(); i-- > 0;) {
    if (fp_is_zero(coefficients.at(i)) == 0) {
      return Larger(coefficients.at(i));
    }
  }
  return false;
}

/**
 * @param[in] x      Abscissa of a point.
 * @param[in] flags  Metadata bits of the first byte.
 *
 * @return The bytes of @p x, highest coefficient first, with @p flags.
 */
Bytes Abscissa(const fp_t x, uint8_t flags)
{
  Bytes out = FpBytes(x);
  out.at(0) |= flags;
  return out;
}

Bytes Abscissa(const fp4_t x, uint8_t flags)
{
  Bytes out;
  const auto coefficients = Coefficients(x);
  for (size_t i = coefficients.size(); i-- > 0;) {
    const Bytes part = FpBytes(coefficients.at(i));
    out.insert(out.end(), part.begin(), part.end());
  }
  out.at(0) |= flags;
  return out;
}

/**
 * @param[in] p  Point to encode.
 *
 * @return The compressed encoding of section 5 of draft-irtf-cfrg-pairing-friendly-curves-16.
 */
std::string Encode(const G1& p)
{
  if (ep_is_infty(p.v) == 1) {
    Bytes out(FpSize());
    out.at(0) = kCompressed | kInfinity;
    return Hex(out);
  }
  return Hex(Abscissa(p.v->x, kCompressed | (Larger(p.v->y) ? kSign : 0)));
}

std::string Encode(const G2& p)
{
  if (ep4_is_infty(p.v) == 1) {
    Bytes out(4 * FpSize());
    out.at(0) = kCompressed | kInfinity;
    return Hex(out);
  }
  return Hex(Abscissa(p.v->x, kCompressed | (Larger(p.v->y) ? kSign : 0)));
}

/** Stops unless the parameters RELIC holds are those of the curve. */
void CheckCurve()
{
  const Json& curve = Source().curve;
  Int p;
  bn_read_raw(p.v, fp_prime_get(), RLC_FP_DIGS);
  Require(p == Number(curve.at("p")), "p differs");
  Require(Order() == Number(curve.at("r")), "r differs");

  const auto u = curve.at("seed").get<int64_t>();
  Int seed;
  Int expected;
  fp_prime_get_par(seed.v);
  bn_set_dig(expected.v, static_cast<dig_t>(u < 0 ? -u : u));
  if (u < 0) {
    bn_neg(expected.v, expected.v);
  }
  Require(seed == expected, "the seed differs");

  Int cofactor;
  ep_curve_get_cof(cofactor.v);
  Require(cofactor == Number(curve.at("h1")), "the cofactor of G1 differs");
  fp_t b{};
  fp_set_dig(b, curve.at("b").get<dig_t>());
  Require(fp_cmp(ep_curve_get_b(), b) == RLC_EQ, "b differs");
  // RELIC holds the square of BETA, also a primitive cube root of one.
  fp_t beta{};
  ReadFp(beta, curve.at("beta"));
  fp_sqr(beta, beta);
  Require(fp_cmp(ep_curve_get_beta(), beta) == RLC_EQ, "BETA differs");
  G1 g1;
  ReadFp(g1.v->x, curve.at("g1").at(0));
  ReadFp(g1.v->y, curve.at("g1").at(1));
  fp_set_dig(g1.v->z, 1);
  g1.v->coord = EC_AFFIN;
  Require(Generator1() == g1, "the generator of G1 differs");

  const int twist = Text(curve.at("twist")) == "D" ? RLC_EP_DTYPE : RLC_EP_MTYPE;
  Require(ep4_curve_is_twist() == twist, "the type of the twist differs");
  fp4_t b2{};
  ReadFp4(b2, curve.at("twist_b"));
  Require(fp4_cmp(ep4_curve_get_b(), b2) == RLC_EQ, "the constant of the twist differs");
  ep4_curve_get_cof(cofactor.v);
  Require(cofactor == Number(curve.at("h2")), "the cofactor of G2 differs");
  const G2 g2 = Generator2();
  Require(ep4_on_curve(g2.v) == 1 && InSubgroup(g2), "the generator of G2 is outside G2");
}

/** @return hash_to_curve of each message under its tag. */
Json HashRows()
{
  Json rows = Json::object();
  for (const auto& message : Source().inputs.at("hash").items()) {
    for (const auto& tag : message.value().items()) {
      const Json& input = tag.value();
      const G1 point = Hash(Unhex(message.key()), Text(input.at("dst")));
      Require(ep_on_curve(point.v) == 1 && InSubgroup(point), "a hash left G1");
      Json row = input;
      row["out"] = Encode(point);
      rows[message.key()][tag.key()] = row;
    }
  }
  return rows;
}

/**
 * @param[in] generator  Generator of the group.
 *
 * @return Each scalar times @p generator.
 */
template <typename Point>
Json MultipleRows(const Point& generator)
{
  Json rows = Json::object();
  for (const auto& entry : Source().inputs.at("mul").items()) {
    const Point point = generator * Number(Input(entry.value(), "k", entry.key()));
    Require(InSubgroup(point), "a multiple left the group");
    Json row = entry.value();
    row["out"] = Encode(point);
    rows[entry.key()] = row;
  }
  return rows;
}

/**
 * @param[in] msg  Message in hex.
 *
 * @return hash_to_curve of @p msg under the tag of signatures.
 */
G1 HashToSign(const Json& msg)
{
  return Hash(Unhex(Text(msg)), Text(Source().curve.at("sig_dst")));
}

/** @return SkToPk, Sign and PopProve of each key and message. */
Json SignRows()
{
  const G2 g2 = Generator2();
  Json rows = Json::object();
  for (const auto& key : Source().inputs.at("sign").items()) {
    for (const auto& message : key.value().items()) {
      const Json& input = message.value();
      const Int sk = Number(Input(input, "sk", key.key()));
      const G2 pk = g2 * sk;
      const std::string pk_hex = Encode(pk);
      const G1 pop_base = Hash(Unhex(pk_hex), Text(Source().curve.at("pop_dst")));
      const G1 pop = pop_base * sk;
      Require(Pairing(pop, g2) == Pairing(pop_base, pk), "a proof of possession fails");
      const G1 base = HashToSign(message.key());
      const G1 sig = base * sk;
      Require(Pairing(sig, g2) == Pairing(base, pk), "a signature fails");
      Json row = input;
      row["pk"] = pk_hex;
      row["sig"] = Encode(sig);
      row["pop"] = Encode(pop);
      rows[key.key()][message.key()] = row;
    }
  }
  return rows;
}

/** @return The sum of the signatures, and RELIC's verdict on the listed pairs. */
Json AggregateRows()
{
  const G2 g2 = Generator2();
  Json rows = Json::array();
  for (const Json& input : Source().inputs.at("aggregate")) {
    G1 sig;
    for (const Json& signer : input.at("signers")) {
      sig = sig + HashToSign(signer.at("msg")) * Number(signer.at("sk"));
    }
    Gt product;
    Json row = Json{{"pks", Json::array()}, {"msgs", Json::array()}};
    for (const Json& listed : input.at("listed")) {
      const G2 pk = g2 * Number(listed.at("sk"));
      product = product * Pairing(HashToSign(listed.at("msg")), pk);
      row["pks"].push_back(Encode(pk));
      row["msgs"].push_back(listed.at("msg"));
    }
    row["sig"] = Encode(sig);
    row["out"] = product == Pairing(sig, g2) ? "valid" : "invalid";
    rows.push_back(row);
  }
  return rows;
}

/**
 * @param[in] coefficients  Coefficients, the constant first.
 * @param[in] x             Point to evaluate at.
 *
 * @return The polynomial with coefficients @p coefficients at @p x.
 */
Int Evaluate(const std::vector<Int>& coefficients, const Int& x)
{
  Int out;
  for (size_t i = coefficients.size(); i-- > 0;) {
    out = out * x + coefficients.at(i);
  }
  return out;
}

/**
 * @param[in] ids  Distinct share ids.
 * @param[in] i    Index into @p ids.
 *
 * @return The Lagrange coefficient at zero of the @p i th of @p ids.
 */
Int Lagrange(const std::vector<Int>& ids, size_t i)
{
  Int numerator = One();
  Int denominator = One();
  for (size_t j = 0; j < ids.size(); ++j) {
    if (j != i) {
      numerator = numerator * ids.at(j);
      denominator = denominator * (ids.at(j) - ids.at(i));
    }
  }
  return numerator * denominator.Inverse();
}

/** @return Shares of each polynomial, and the signature they recover. */
Json ThresholdRows()
{
  const G2 g2 = Generator2();
  Json rows = Json::object();
  for (const auto& threshold : Source().inputs.at("threshold").items()) {
    for (const auto& count : threshold.value().items()) {
      const Json& input = count.value();
      const G1 base = HashToSign(input.at("msg"));
      Json row = Json{{"msg", input.at("msg")}, {"ids", input.at("ids")}};
      std::vector<Int> coefficients;
      for (const Json& coefficient : input.at("coefficients")) {
        coefficients.push_back(Number(coefficient));
        row["master_pks"].push_back(Encode(g2 * coefficients.back()));
      }
      std::vector<Int> ids;
      std::vector<G1> sigs;
      for (const Json& id : input.at("ids")) {
        ids.push_back(Number(id));
        const Int share = Evaluate(coefficients, ids.back());
        sigs.push_back(base * share);
        row["pk_shares"].push_back(Encode(g2 * share));
        row["sig_shares"].push_back(Encode(sigs.back()));
      }
      const G1 sig = base * coefficients.at(0);
      G1 recovered;
      for (size_t i = 0; i < ids.size(); ++i) {
        recovered = recovered + sigs.at(i) * Lagrange(ids, i);
      }
      Require(recovered == sig, "the shares do not recover the signature");
      row["sig"] = Encode(sig);
      rows[threshold.key()][count.key()] = row;
    }
  }
  return rows;
}

/**
 * @param[in] e  Element of the target group.
 *
 * @return The coefficients of @p e, those of w^0 to w^5 over the tower of the crate.
 */
std::vector<std::string> GtCoefficients(const Gt& e)
{
  std::vector<std::string> out;
  for (size_t k = 0; k < 6; ++k) {
    for (const dig_t* c : Coefficients(e.v[k % 3][k / 3])) {
      out.push_back(Hex(FpBytes(c)));
    }
  }
  return out;
}

/** @return e([a] g1, [b] g2) for each pair of scalars. */
Json PairingRows()
{
  const G1 g1 = Generator1();
  const G2 g2 = Generator2();
  const Gt base = Pairing(g1, g2);
  Require(!(base == Gt()) && base.Pow(Order()) == Gt(), "the pairing degenerates");
  Json rows = Json::object();
  for (const auto& first : Source().inputs.at("pairing").items()) {
    for (const auto& second : first.value().items()) {
      const Json& input = second.value();
      const Int a = Number(Input(input, "a", first.key()));
      const Int b = Number(Input(input, "b", second.key()));
      const Gt e = Pairing(g1 * a, g2 * b);
      Require(e == base.Pow(a * b), "the pairing is not bilinear");
      Json row = input;
      row["out"] = GtCoefficients(e);
      rows[first.key()][second.key()] = row;
    }
  }
  return rows;
}

/**
 * @param[in] x  Abscissa of E.
 *
 * @return What decoding finds at @p x, once RELIC's checks agree.
 */
std::string_view DecodeG1(const fp_t x)
{
  G1 point;
  fp_copy(point.v->x, x);
  fp_set_dig(point.v->z, 1);
  point.v->coord = EC_AFFIN;
  fp_t rhs{};
  ep_rhs(rhs, x);
  if (fp_srt(point.v->y, rhs) == 0) {
    return "not_on_curve";
  }
  const bool in = InSubgroup(point);
  Require(ep_on_curve(point.v) == 1, "a root is off the curve");
  Require(in == (g1_is_valid(point.v) == 1), "RELIC's subgroup checks disagree");
  return in ? "valid" : "not_in_subgroup";
}

std::string_view DecodeG2(const fp4_t x)
{
  G2 point;
  fp4_copy(point.v->x, x);
  fp4_set_dig(point.v->z, 1);
  point.v->coord = EC_AFFIN;
  fp4_t rhs{};
  ep4_rhs(rhs, x);
  if (fp4_srt(point.v->y, rhs) == 0) {
    return "not_on_curve";
  }
  const bool in = InSubgroup(point);
  Require(ep4_on_curve(point.v) == 1, "a root is off the curve");
  Require(in == (g2_is_valid(point.v) == 1), "RELIC's subgroup checks disagree");
  return in ? "valid" : "not_in_subgroup";
}

/**
 * @param[in] row     Row of the inputs to decode.
 * @param[in] key     Key of the row, the abscissa in hex where the row omits it.
 * @param[in] degree  Count of the coefficients of the abscissa.
 *
 * @return The coefficients of the abscissa, each in hex.
 */
Json AbscissaHex(const Json& row, const std::string& key, size_t degree)
{
  return row.contains("x") ? row.at("x") : Coefficients(key, degree);
}

/**
 * @param[in] x     Abscissa of a point.
 * @param[in] sign  Whether the point has the larger ordinate, as JSON spells it.
 *
 * @return The compressed encoding of the point in hex.
 */
template <typename Element>
std::string Encoded(const Element& x, const std::string& sign)
{
  return Hex(Abscissa(x, kCompressed | (sign == "true" ? kSign : 0)));
}

/**
 * @param[in] input    Encoding of an abscissa, beside its coefficients.
 * @param[in] encoded  RELIC's encoding of those coefficients.
 * @param[in] out      What decoding finds there.
 *
 * @return The encoding with RELIC's verdict.
 */
Json Decoded(const Json& input, const std::string& encoded, std::string_view out)
{
  Require(encoded == Text(input.at("in")), "an encoding holds another abscissa");
  return Json{{"in", input.at("in")}, {"out", out}};
}

/** @return RELIC's verdict on compressed points of G1. */
Json DecodeG1Rows()
{
  Json rows = Json::object();
  for (const auto& found : Source().inputs.at("decode_g1").items()) {
    for (const auto& sign : found.value().items()) {
      fp_t x{};
      ReadFp(x, AbscissaHex(sign.value(), found.key(), 1).at(0));
      rows[found.key()][sign.key()] = Decoded(sign.value(), Encoded(x, sign.key()), DecodeG1(x));
    }
  }
  return rows;
}

/** @return RELIC's verdict on compressed points of G2. */
Json DecodeG2Rows()
{
  Json rows = Json::object();
  for (const auto& found : Source().inputs.at("decode_g2").items()) {
    for (const auto& sign : found.value().items()) {
      fp4_t x{};
      ReadFp4(x, AbscissaHex(sign.value(), found.key(), 4));
      rows[found.key()][sign.key()] = Decoded(sign.value(), Encoded(x, sign.key()), DecodeG2(x));
    }
  }
  return rows;
}

int Write()
{
  CheckCurve();
  Json corpus = Json::object();
  corpus["hash"] = HashRows();
  corpus["mul_g1"] = MultipleRows(Generator1());
  corpus["mul_g2"] = MultipleRows(Generator2());
  corpus["sign"] = SignRows();
  corpus["aggregate"] = AggregateRows();
  corpus["threshold"] = ThresholdRows();
  corpus["pairing"] = PairingRows();
  corpus["decode_g1"] = DecodeG1Rows();
  corpus["decode_g2"] = DecodeG2Rows();
  Require(true, "RELIC failed");
  const std::string text = corpus.dump(2) + "\n";
  const bool written = std::fwrite(text.data(), 1, text.size(), stdout) == text.size();
  return written && std::fflush(stdout) == 0 ? 0 : 1;
}
} // namespace

int main(int argc, char** argv)
{
  if (argc != 3) {
    std::fputs("usage: gen_relic <curve.json5> <inputs.json5>\n", stderr);
    return 2;
  }
  if (core_init() != RLC_OK || ep_param_set(B24_P509) != RLC_OK) {
    std::fputs("RELIC has no BLS24-509\n", stderr);
    core_clean();
    return 1;
  }
  int code = 1;
  try {
    Source().curve = Read(argv[1]);
    Source().inputs = Read(argv[2]);
    code = Write();
  } catch (const std::exception& e) {
    std::fprintf(stderr, "%s\n", e.what());
  }
  core_clean();
  return code;
}
