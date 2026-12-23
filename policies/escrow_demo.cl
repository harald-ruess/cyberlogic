% Sample Cyberlogic Hereditary Harrop Transaction Policy (escrow_demo.cl)
%
% Modal attestation syntax:  Principal |> Claim
% Sequential privacy barrier: PublicGuard >> SensitiveSubgoal

export settled(Tx, Buyer, Seller, Amt) :-
    notary |> escrow_locked(Tx, Buyer, Amt),
    Seller |> delivery_ready(Tx, Buyer).

% Bank B's private rule: collapsed behind (bank_b |> credit_ok(Buyer, Amt))
private credit_ok(Buyer, Amt) :-
    member_bank(Buyer, Bank),
    trusted_correspondent(Bank)
    >>
    sufficient_liquidity(Buyer, Amt).
