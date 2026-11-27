CXX      := g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -Iinclude
LDFLAGS  := -lpthread

SRC      := src/crypto_utils.cpp src/ticket.cpp src/network.cpp src/authority.cpp

TARGETS  := master_keygen as_node tgs_node service_server client attacks

.PHONY: all clean keys demo-attacks run-demo

all: $(TARGETS)

master_keygen: src/master_keygen.cpp $(SRC)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

as_node: src/as_node.cpp $(SRC)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

tgs_node: src/tgs_node.cpp $(SRC)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

service_server: src/service_server.cpp $(SRC)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

client: src/client.cpp $(SRC)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

attacks: src/attacks.cpp $(SRC)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

clean:
	rm -f $(TARGETS) test_schnorr test_schnorr2 test_schnorr3 test_math test_powmod test_roundtrip
	rm -rf keys/

# Step 1: Generate all keys (MUST run before starting any node)
keys: master_keygen
	./master_keygen

# Step 2: Run all attack scenarios (offline, no network needed)
demo-attacks: keys attacks
	./attacks

# Full network demo: keygen → start all servers → run client → stop
run-demo: all
	@echo "=== Step 1: Key Generation ==="
	./master_keygen
	@echo ""
	@echo "=== Step 2: Starting Authority Nodes ==="
	./as_node  AS1  8001 >/tmp/as1.log  2>&1 & echo "  AS1  started (port 8001)"
	./as_node  AS2  8002 >/tmp/as2.log  2>&1 & echo "  AS2  started (port 8002)"
	./as_node  AS3  8003 >/tmp/as3.log  2>&1 & echo "  AS3  started (port 8003)"
	./tgs_node TGS1 8011 >/tmp/tgs1.log 2>&1 & echo "  TGS1 started (port 8011)"
	./tgs_node TGS2 8012 >/tmp/tgs2.log 2>&1 & echo "  TGS2 started (port 8012)"
	./tgs_node TGS3 8013 >/tmp/tgs3.log 2>&1 & echo "  TGS3 started (port 8013)"
	./service_server fileserver 9001 >/tmp/svc.log 2>&1 & echo "  fileserver started (port 9001)"
	@echo "Waiting for nodes to initialise..."
	@sleep 2
	@echo ""
	@echo "=== Step 3: Running Clients ==="
	./client alice fileserver 9001 || true
	./client bob   fileserver 9001 || true
	@echo ""
	@echo "=== Step 4: Stopping servers ==="
	@pkill -f "as_node"      2>/dev/null || true
	@pkill -f "tgs_node"     2>/dev/null || true
	@pkill -f "service_server" 2>/dev/null || true
	@echo "Done."
