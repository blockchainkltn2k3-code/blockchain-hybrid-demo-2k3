package main

import (
      "bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
	"golang.org/x/crypto/sha3"
)

// StudentRecord - structure stored on ledger
type StudentRecord struct {
	RecordID  string `json:"record_id"`
	StudentID string `json:"student_id"`
	Name      string `json:"name"`
	GPA       string `json:"gpa"`
	Major     string `json:"major"`
	Dept      string `json:"department"`
	Hash      string `json:"hash"`
	Alg       string `json:"algorithm"`
	TxID      string `json:"tx_id"`
}

// RecordContent for Merkle Tree (implements mt.DataBlock)
type RecordContent struct {
	Payload []byte
}

func (r RecordContent) Serialize() ([]byte, error) {
	return r.Payload, nil
}

type SmartContract struct {
	contractapi.Contract
}

// AddRecord - add or update a student record, then update Merkle Root
func (s *SmartContract) AddRecord(ctx contractapi.TransactionContextInterface, recordID string, recordJSON string) (string, error) {
	if len(recordID) == 0 {
		return "", errors.New("recordID required")
	}
	var rec StudentRecord
	if err := json.Unmarshal([]byte(recordJSON), &rec); err != nil {
		return "", err
	}
	// Simple department whitelist
	if rec.Dept != "DaoTao" && rec.Dept != "QuanLySV" && rec.Dept != "CNTT" {
		return "", fmt.Errorf("department %s not permitted", rec.Dept)
	}
	// recompute hash deterministically
	computed := computeHash(rec, rec.Alg)
	if computed != rec.Hash {
		return "", fmt.Errorf("hash mismatch: computed %s != provided %s", computed, rec.Hash)
	}
	txID := ctx.GetStub().GetTxID()
	rec.TxID = txID
	bytes, _ := json.Marshal(rec)
	if err := ctx.GetStub().PutState(recordID, bytes); err != nil {
		return "", err
	}
	// Update Merkle Root after add
	if err := s.updateMerkleRoot(ctx); err != nil {
		return "", err
	}
	return txID, nil
}

// QueryRecord - get a record by recordID
func (s *SmartContract) QueryRecord(ctx contractapi.TransactionContextInterface, recordID string) (string, error) {
	bytes, err := ctx.GetStub().GetState(recordID)
	if err != nil {
		return "", err
	}
	if bytes == nil {
		return "", fmt.Errorf("record %s not found", recordID)
	}
	return string(bytes), nil
}

// GetAllHashes - return JSON array of objects {record_id, hash, algorithm, department, tx_id}
func (s *SmartContract) GetAllHashes(ctx contractapi.TransactionContextInterface) (string, error) {
	results := []map[string]string{}
	iterator, err := ctx.GetStub().GetStateByRange("", "")
	if err != nil {
		return "", err
	}
	defer iterator.Close()
	for iterator.HasNext() {
		res, err := iterator.Next()
		if err != nil {
			return "", err
		}
		// Skip Merkle Root key
		if res.Key == "merkle_root" {
			continue
		}
		var rec StudentRecord
		_ = json.Unmarshal(res.Value, &rec)
		entry := map[string]string{
			"record_id":  rec.RecordID,
			"hash":       rec.Hash,
			"algorithm":  rec.Alg,
			"department": rec.Dept,
			"tx_id":      rec.TxID,
		}
		results = append(results, entry)
	}
	out, _ := json.Marshal(results)
	return string(out), nil
}

// GetMerkleRoot - get current Merkle Root
func (s *SmartContract) GetMerkleRoot(ctx contractapi.TransactionContextInterface) (string, error) {
	bytes, err := ctx.GetStub().GetState("merkle_root")
	if err != nil {
		return "", err
	}
	if bytes == nil {
		return "", errors.New("merkle root not found")
	}
	return string(bytes), nil
}

// VerifyMerkleRoot - verify if current Merkle Root matches rebuilt one
func (s *SmartContract) VerifyMerkleRoot(ctx contractapi.TransactionContextInterface) (bool, error) {
	rootBytes, err := ctx.GetStub().GetState("merkle_root")
	if err != nil {
		return false, err
	}
	if rootBytes == nil {
		return false, errors.New("merkle root not found")
	}
	rebuiltRoot, err := s.buildMerkleTree(ctx)
	if err != nil {
		return false, err
	}

	// Giải mã lại Merkle root lưu trong ledger để so sánh byte-to-byte
	stored, err := hex.DecodeString(string(rootBytes))
	if err != nil {
		return false, fmt.Errorf("invalid merkle root encoding: %v", err)
	}

	return bytes.Equal(stored, rebuiltRoot), nil
}

// updateMerkleRoot - rebuild Merkle Tree from all records and save root
func (s *SmartContract) updateMerkleRoot(ctx contractapi.TransactionContextInterface) error {
	root, err := s.buildMerkleTree(ctx)
	if err != nil {
		return err
	}
	rootHex := hex.EncodeToString(root)
	return ctx.GetStub().PutState("merkle_root", []byte(rootHex))
}

// buildMerkleTree - tự xây Merkle Tree deterministic bằng SHA3-256 (không dùng thư viện)
func (s *SmartContract) buildMerkleTree(ctx contractapi.TransactionContextInterface) ([]byte, error) {
	var leafHashes [][]byte

	iterator, err := ctx.GetStub().GetStateByRange("", "")
	if err != nil {
		return nil, err
	}
	defer iterator.Close()

	for iterator.HasNext() {
		res, err := iterator.Next()
		if err != nil {
			return nil, err
		}
		if res.Key == "merkle_root" {
			continue
		}
		var rec StudentRecord
		_ = json.Unmarshal(res.Value, &rec)

		payload := []byte(rec.StudentID + "|" + rec.Name + "|" + rec.GPA + "|" + rec.Major + "|" + rec.Dept)
		sum := sha3.Sum256(payload)
		leafHashes = append(leafHashes, sum[:])
	}

	// Nếu chưa có record
	if len(leafHashes) == 0 {
		sum := sha3.Sum256([]byte("genesis"))
		return sum[:], nil
	}

	// Nếu chỉ có 1 record
	if len(leafHashes) == 1 {
		return leafHashes[0], nil
	}

	// Sort để đảm bảo cùng thứ tự cho mọi peer
	sort.Slice(leafHashes, func(i, j int) bool {
		return hex.EncodeToString(leafHashes[i]) < hex.EncodeToString(leafHashes[j])
	})

	// Ghép cặp từng level cho tới khi còn 1 node (root)
	for len(leafHashes) > 1 {
		var nextLevel [][]byte
		for i := 0; i < len(leafHashes); i += 2 {
			if i+1 == len(leafHashes) {
				// Nếu lẻ, nhân đôi node cuối
				concat := append(leafHashes[i], leafHashes[i]...)
				sum := sha3.Sum256(concat)
				nextLevel = append(nextLevel, sum[:])
			} else {
				concat := append(leafHashes[i], leafHashes[i+1]...)
				sum := sha3.Sum256(concat)
				nextLevel = append(nextLevel, sum[:])
			}
		}
		leafHashes = nextLevel
	}
	return leafHashes[0], nil
}

// computeHash - deterministic serialization: StudentID|Name|GPA|Major|Dept
func computeHash(rec StudentRecord, alg string) string {
	payload := rec.StudentID + "|" + rec.Name + "|" + rec.GPA + "|" + rec.Major + "|" + rec.Dept
	if alg == "md5" {
		sum := md5.Sum([]byte(payload))
		return hex.EncodeToString(sum[:])
	}
	// default: sha3_256
	sum := sha3.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func main() {
	chaincode, err := contractapi.NewChaincode(new(SmartContract))
	if err != nil {
		fmt.Printf("Error create student chaincode: %s\n", err.Error())
		return
	}
	if err := chaincode.Start(); err != nil {
		fmt.Printf("Error starting student chaincode: %s\n", err.Error())
	}
}
