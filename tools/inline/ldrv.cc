// A driver that pulls most of leveldb into one program (NEXT item 2's answer key;
// tools/inline/build_programs.sh).
#include "leveldb/db.h"
#include "leveldb/write_batch.h"
#include "leveldb/cache.h"
#include "leveldb/filter_policy.h"
#include <cstdio>
#include <string>
#include <vector>
int main(int argc, char **argv) {
  leveldb::Options o; o.create_if_missing = true;
  o.block_cache = leveldb::NewLRUCache(1 << 20);
  o.filter_policy = leveldb::NewBloomFilterPolicy(10);
  leveldb::DB *db; std::string dir = argc > 1 ? argv[1] : "/tmp/ldrv";
  leveldb::Status s = leveldb::DB::Open(o, dir, &db);
  if (!s.ok()) { std::printf("%s\n", s.ToString().c_str()); return 1; }
  leveldb::WriteBatch b;
  for (int i = 0; i < 1000; i++) b.Put("k" + std::to_string(i), std::string(i % 50, 'v'));
  db->Write(leveldb::WriteOptions(), &b);
  std::string v; db->Get(leveldb::ReadOptions(), "k7", &v);
  leveldb::Iterator *it = db->NewIterator(leveldb::ReadOptions());
  size_t n = 0; for (it->SeekToFirst(); it->Valid(); it->Next()) n += it->value().size();
  delete it;
  db->CompactRange(nullptr, nullptr);
  std::string p; db->GetProperty("leveldb.stats", &p);
  std::printf("%zu %zu %zu\n", v.size(), n, p.size());
  delete db; leveldb::DestroyDB(dir, o);
  delete o.block_cache; delete o.filter_policy;
  return 0;
}
