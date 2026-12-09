const {funcer} = require("./funcer");
const {
    makeStorageItemNonInit,
    FC_COLLECTION,
    DNS_NEXT_RESOLVER_PREFIX,
    AUCTION_START_DURATION,
    TOS,
    COLLECTION_ADDRESS,
    OWNER_ADDRESS,
    USER_ADDRESS,
    YEAR,
    FC_ITEM,
    makeStorageItemComplete,
    makeStorageItem, CONTENT, AUCTION_START_TIME, CONTENT_EMPTY
} = require("./utils");

const makeStorageItem2 = ({auctionEndTime}) => {
    return [
        "uint256", '38930916800118655128984401856443062677799436388671332167772672007419684920584', // index,
        "Address", '0:' + COLLECTION_ADDRESS, // collection_address
        "uint2", '0', // owner_address - zero address
        'cell', CONTENT_EMPTY,
        'cell', [ // domain
            'string', 'alice',
        ],
        'uint1', 1, // auction maybe
        'cell', [ // auction
            'Address', '0:' + USER_ADDRESS, // max_bid_address
            'coins', 20000 * TOS, // max_bid_amount
            'uint64', (AUCTION_START_TIME + AUCTION_START_DURATION) // auction_end_time
        ],
        'uint64', AUCTION_START_TIME, // last_fill_up_time
        'uint64', AUCTION_START_TIME // auction_start_time
    ];
}


funcer({'logVmOps': false, 'logFiftCode': false}, {
    'path': './func/',
    'fc': FC_ITEM,
    'data': makeStorageItemComplete({lastFillUpTime: AUCTION_START_TIME - YEAR - 1}),
    'in_msgs': [
        {
            "time": AUCTION_START_TIME,
            "sender": '0:' + USER_ADDRESS,
            "contract_balance": 21000 * TOS,
            "amount": 20000 * TOS,
            "body": [
                "uint32", 0x4ed14b65,
                "uint64", 123,
            ],
            "new_data": makeStorageItem2({}),
            "out_msgs": [
                {
                    "type": "Internal",
                    "to": "0:" + OWNER_ADDRESS,
                    "amount": 999 * TOS,
                    "sendMode": 2,
                    "body": [
                        "uint32", 0x4ed14b65, // op
                        "uint64", 123, // query_id
                    ],
                },
            ]
        },
        ]
});

