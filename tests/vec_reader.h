/**
 * @file
 *
 * A reader for the known-answer files that come from NIST's ACVP sets.
 *
 * One `primitive` line, then cases: `case <name>` and `<field> <value>` lines
 * until the next case. It fails closed. A field outside the list the caller
 * allows, a repeated field the caller did not allow to repeat, a field before
 * the first case, a second primitive line, a primitive that is not the one
 * expected, or a hex value with an uppercase or odd digit, is a corrupt file
 * and not a case to skip.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GSEC_TEST_VEC_READER_H
#define GHOTI_IO_GSEC_TEST_VEC_READER_H

#include "test_helpers.h"

#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace gsectest {

using Bytes = std::vector<unsigned char>;

struct VecCase {
  std::string name;
  std::map<std::string, std::vector<std::string>> fields;

  bool has(const std::string & key) const {
    return fields.count(key) != 0;
  }

  const std::string & one(const std::string & key) const {
    static const std::string none;
    auto it = fields.find(key);
    return it == fields.end() ? none : it->second.front();
  }
};

/** Lowercase hex to bytes; "-" is empty. False on anything else. */
inline bool vec_hex(const std::string & text, Bytes * out) {
  out->clear();
  if (text == "-") {
    return true;
  }
  if (text.empty() || text.size() % 2 != 0) {
    return false;
  }
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    return -1;
  };
  for (size_t i = 0; i < text.size(); i += 2) {
    int hi = nibble(text[i]);
    int lo = nibble(text[i + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    out->push_back(static_cast<unsigned char>((hi << 4) | lo));
  }
  return true;
}

/** Read tests/data/vectors/<file>. On failure, cases is empty and error
 *  says why. */
inline bool read_vec(const std::string & file, const std::string & primitive,
    const std::set<std::string> & allowed,
    const std::set<std::string> & repeatable, std::vector<VecCase> * cases,
    std::string * error) {
  cases->clear();
  std::ifstream in(data_dir() + "/vectors/" + file, std::ios::binary);
  if (!in) {
    *error = "cannot open " + file;
    return false;
  }
  std::string line;
  bool saw_primitive = false;
  int number = 0;
  while (std::getline(in, line)) {
    number++;
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty() || line[0] == '#') {
      continue;
    }
    std::istringstream row(line);
    std::string key;
    std::string value;
    std::string extra;
    row >> key >> value;
    if (key.empty() || value.empty() || (row >> extra)) {
      *error = file + ": malformed line " + std::to_string(number);
      cases->clear();
      return false;
    }
    if (key == "primitive") {
      if (saw_primitive || value != primitive) {
        *error = file + ": primitive line " + std::to_string(number);
        cases->clear();
        return false;
      }
      saw_primitive = true;
      continue;
    }
    if (!saw_primitive) {
      *error = file + ": no primitive line before line " +
          std::to_string(number);
      return false;
    }
    if (key == "case") {
      cases->push_back(VecCase());
      cases->back().name = value;
      continue;
    }
    if (cases->empty() || allowed.count(key) == 0) {
      *error = file + ": field " + key + " at line " + std::to_string(number);
      cases->clear();
      return false;
    }
    auto & slot = cases->back().fields[key];
    if (!slot.empty() && repeatable.count(key) == 0) {
      *error = file + ": repeated " + key + " at line " +
          std::to_string(number);
      cases->clear();
      return false;
    }
    slot.push_back(value);
  }
  if (cases->empty()) {
    *error = file + ": no cases";
    return false;
  }
  return true;
}

/** The hex field, decoded, or a test failure. */
inline Bytes vec_bytes(const VecCase & c, const std::string & key) {
  Bytes out;
  if (!c.has(key) || !vec_hex(c.one(key), &out)) {
    ADD_FAILURE() << c.name << ": field " << key << " missing or not hex";
    out.clear();
  }
  return out;
}

} /* namespace gsectest */

#endif /* GHOTI_IO_GSEC_TEST_VEC_READER_H */
