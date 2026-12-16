from pathlib import Path
root=Path(__file__).resolve().parents[1]
p=root/'src/wotsc.hpp'
s=p.read_text().replace('unsigned steps);','unsigned steps, Address address = {});').replace('const Digest256 &seed);','const Digest256 &seed, Address address = {});').replace('ADRS-lite fixes key identity at zero.','Do not reuse a seed/address identity for different messages.').replace('= wots_max_iterations);','= wots_max_iterations, Address address = {});')
p.write_text(s)
p=root/'src/wotsc.cpp';s=p.read_text()
s=s.replace('unsigned steps)','unsigned steps, Address address)').replace('const Digest256 &seed)','const Digest256 &seed, Address address)').replace('std::uint32_t max_iterations)','std::uint32_t max_iterations, Address address)')
s=s.replace('Address adrs{AddressType::wots_hash, index, 0};','Address adrs = address;\n        adrs.set_type(AddressType::wots_hash); adrs.chain = index; adrs.step = 0;')
s=s.replace('Address adrs{AddressType::keygen_wots};','Address adrs = address;\n        adrs.set_type(AddressType::keygen_wots); adrs.set_suffix(0);')
s=s.replace('wots_secret_key(secret, seed)','wots_secret_key(secret, seed, address)')
s=s.replace('i, 0, 15);','i, 0, 15, address);').replace('i, 0, digits[i]);','i, 0, digits[i], address);').replace('i, digits[i], 15 - digits[i]);','i, digits[i], 15 - digits[i], address);')
s=s.replace('return thl(seed, Address{AddressType::wots_pk}, elements);','address.set_type(AddressType::wots_pk);\n        return thl(seed, address, elements);')
s=s.replace('h_select(seed, Address{AddressType::sign_msg}, sig.salt, message)','h_select(seed, address, sig.salt, message)')
s=s.replace('WotsSignature sig;','address.set_type(AddressType::sign_msg);\n        WotsSignature sig;')
s=s.replace('        auto digits = unpack_nibbles(h_select(seed, address, sig.salt, message));','        address.set_type(AddressType::sign_msg);\n        auto digits = unpack_nibbles(h_select(seed, address, sig.salt, message));')
p.write_text(s)
