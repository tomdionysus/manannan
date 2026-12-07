//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/rollover.h"

#include <yaml-cpp/yaml.h>

#include <stdexcept>

namespace manannan::daemon {

RolloverStep roll(RolloverState state, std::int64_t now, bool next_in_sets, const RolloverTimes& times) {
  RolloverStep step;
  if (state.since == 0) state.since = now;  // the first generation begins now
  if (next_in_sets && state.next_in_set == 0) state.next_in_set = now;
  if (!next_in_sets) state.next_in_set = 0;  // a set that lost it starts the wait again
  // The switch: the period is over, and resolvers have had the next key long enough.
  if (now >= state.since + times.period && state.next_in_set != 0 && now >= state.next_in_set + 2 * times.ttl) {
    state = RolloverState{state.generation + 1, now, 0, now + times.retire, state.sha384_from};
    step.advanced = true;
  }
  step.publish.push_back(state.generation);
  step.publish.push_back(state.generation + 1);
  if (state.generation > 0 && now < state.old_until) step.publish.push_back(state.generation - 1);
  step.state = state;
  return step;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::string encode_rollover(const RolloverState& state) {
  YAML::Emitter out;
  out << YAML::Flow << YAML::BeginMap << YAML::Key << "generation" << YAML::Value << state.generation << YAML::Key << "since" << YAML::Value << state.since
      << YAML::Key << "next_in_set" << YAML::Value << state.next_in_set << YAML::Key << "old_until" << YAML::Value << state.old_until;
  if (state.sha384_from) out << YAML::Key << "sha384_from" << YAML::Value << *state.sha384_from;
  out << YAML::EndMap;
  return out.c_str();
}

RolloverState decode_rollover(const std::string& text) {
  try {
    const YAML::Node n = YAML::Load(text);
    if (!n.IsMap()) throw std::runtime_error("a rollover state is a map");
    RolloverState state{n["generation"].as<std::uint64_t>(), n["since"].as<std::int64_t>(), n["next_in_set"].as<std::int64_t>(),
                        n["old_until"].as<std::int64_t>(), std::nullopt};
    if (const auto from = n["sha384_from"]) state.sha384_from = from.as<std::uint64_t>();
    return state;
  } catch (const YAML::Exception& error) {
    throw std::runtime_error(std::string("not a rollover state: ") + error.what());
  }
}

}  // namespace manannan::daemon
