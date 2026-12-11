// A driver that pulls most of yaml-cpp into one program (item 2's answer key).
#include "yaml-cpp/yaml.h"
#include <iostream>
#include <map>
#include <string>
#include <vector>
int main(int argc, char **argv) {
  std::string text = argc > 1 ? argv[1] : "a: [1, 2, 3]\nb: {x: hello, y: 2.5}\nc: |\n  multi\n  line\n";
  YAML::Node n = YAML::Load(text);
  YAML::Emitter out;
  out << YAML::BeginMap << YAML::Key << "copy" << YAML::Value << n << YAML::EndMap;
  std::vector<int> a = n["a"].as<std::vector<int>>();
  std::map<std::string, std::string> b;
  for (auto it = n["b"].begin(); it != n["b"].end(); ++it) b[it->first.as<std::string>()] = it->second.as<std::string>();
  YAML::Node m; m["list"].push_back(1); m["list"].push_back("two"); m["s"] = std::string(text.size(), 'x');
  std::cout << out.c_str() << "\n" << a.size() << " " << b.size() << " " << YAML::Dump(m).size() << "\n";
  return 0;
}
