# Imports                                                                                                              #
from socket import *
import struct, time, select, sys, getopt, argparse


class IcmpHelperLibrary:
    """
    Library containing all objects and methods for full route tracing.

    Follows specifications at https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml
    """
    # ################################################################################################################ #
    # IcmpHelperLibrary Private Functions                                                                              #
    # ################################################################################################################ #
    def __sendPings(self, host, n, maxtime, verbose, debug):
        """Send pings to host and track RTT of each"""

        # Track ping performance
        valid_replies = 0
        invalid_replies = 0
        sum_rtt = 0
        min_rtt = float('inf')
        max_rtt = float('-inf')

        for i in range(n):
            # Initialize packet
            icmpPacket = IcmpHelperLibrary.IcmpPacket(maxtime = maxtime)

            # Designate as single ping rather than traceRoute() call
            icmpPacket.setIsPing()

            # Turn on verbose printing if requested
            if verbose:
                icmpPacket.setIsVerbose()

            # Turn on debug print statements if requested
            if debug == "packet":
                icmpPacket.setDebugPacket()
            elif debug == "checksum":
                icmpPacket.setDebugChecksum()
            elif debug == "all":
                icmpPacket.setDebugPacket()
                icmpPacket.setDebugChecksum()

            # Generate unique identifier and limit to 16 bits per ICMP header standards
            packetIdentifier = (time.time_ns() & 0xffff)

            # Set packet sequence number for later identification
            packetSequenceNumber = i

            # Build ICMP for IP payload
            icmpPacket.buildPacket_echoRequest(packetIdentifier, packetSequenceNumber)
            icmpPacket.setIcmpTarget(host)

            # Send ping
            icmpPacket.sendEchoRequest()

            # Update performance metrics
            if icmpPacket.getReceivedValidReply():
                valid_replies += 1
            else:
                invalid_replies += 1

            if icmpPacket.getRTT() != 0:
                sum_rtt += icmpPacket.getRTT()
                min_rtt = min(min_rtt, icmpPacket.getRTT())
                max_rtt = max(max_rtt, icmpPacket.getRTT())

        return [valid_replies, invalid_replies, sum_rtt, min_rtt, max_rtt]


    def __printPingPerformance(self, metrics):
        """Print summary statistics of ping RTTs"""
        print(f"\n---------- Echo Reply Request Performance ----------\n"
              f"Requests sent: {metrics[0] + metrics[1]}\t\t"
              f"Minimum RTT: {metrics[3]:.0f}\n"
              f"Valid replies: {metrics[0]}\t\t"
              f"Average RTT: {(metrics[2] / (metrics[0] + metrics[1])):.2f}\n"
              f"Packet loss: {(1 - (metrics[0] / (metrics[0] + metrics[1]))) * 100:.1f}%\t\t"
              f"Maximum RTT: {metrics[4]:.0f}"
              f"\n"
              )


    def __sendIcmpEchoRequest(self, host, n, maxtime, verbose, debug):
        """Sends pings"""
        # Send pings and store RTT metrics
        rtt_metrics = self.__sendPings(host, n, maxtime, verbose, debug)

        # Print aggregate ping results
        self.__printPingPerformance(rtt_metrics)


    def __sendIcmpTraceRoute(self, host, maxhops, maxtime, verbose, debug):
        """
        Traces packet route from sender to host.

        Uses repeated ICMP Type 8 Code 0 (Echo Request) queries with limited TTL values.
        TTL starts at 1 for the first request and increments for each successive request,
        up to the maxhops value (default 30).
        If a valid reply (Type 11 Code 0 or Type 0 Code 0) with no data errors is received,
        replying IP address and RTT are printed.
        If a valid reply (Type 11 Code 0 or Type 0 Code 0) with corrupted data is received,
        or no reply arrives before the IP timeout, only "*" is printed.
        If an invalid reply (Type 3 Code x) is received, the trace is terminated early.
        """
        ttl = 1

        while ttl <= maxhops:
            # icmpPacket = None
            icmpPacket = IcmpHelperLibrary.IcmpPacket(maxtime = maxtime, ttl = ttl)

            # Turn on verbose printing if requested
            if verbose:
                icmpPacket.setIsVerbose()

            # Turn on debug print statements if requested
            if debug == "packet":
                icmpPacket.setDebugPacket()
            elif debug == "checksum":
                icmpPacket.setDebugChecksum()
            elif debug == "all":
                icmpPacket.setDebugPacket()
                icmpPacket.setDebugChecksum()

            # Generate unique identifier and limit to 16 bits per ICMP header standards
            packetIdentifier = (time.time_ns() & 0xffff)

            # Set packet sequence number for later identification
            packetSequenceNumber = 1

            # Build ICMP for IP payload
            icmpPacket.buildPacket_echoRequest(packetIdentifier, packetSequenceNumber)
            icmpPacket.setIcmpTarget(host)

            # Send ping
            icmpPacket.sendEchoRequest()

            # Terminate on completed trace or unreachable destination. Else, increment ttl
            if icmpPacket.getReplyTypeCode()[0] == 0:
                break
            elif icmpPacket.getReplyTypeCode()[0] == 3:
                print("Destination unreachable. Terminating trace.")
                break
            else:
                ttl += 1

    # ################################################################################################################ #
    # IcmpHelperLibrary Public Functions                                                                               #
    # ################################################################################################################ #
    def sendPing(self, targetHost, n=4, maxtime = 10, verbose = False, debug = None):
        """User-facing ping request"""
        self.__sendIcmpEchoRequest(targetHost, n, maxtime, verbose, debug)

    def traceRoute(self, targetHost, maxhops = 30, maxtime = 10, verbose = False, debug = None):
        """User-facing traceroute request"""
        print(f"Tracing route to {targetHost}")
        self.__sendIcmpTraceRoute(targetHost, maxhops, maxtime, verbose, debug)

    # noinspection none-function-assignment
    class IcmpPacket:
        """
        ICMP Packet Class.

        Packets are built for each iteration in sendPing() and traceRoute().
        These packets are responsible for requesting replies, validating responses, and handling ICMP error codes.
        """
        # ############################################################################################################ #
        # IcmpPacket Class Scope Variables                                                                             #
        # ############################################################################################################ #

        # Response Codes
        ICMPCodes = {  # From: https://www.iana.org/assignments/icmp-parameters#icmp-parameters-codes-0
            0: {
                0: "Valid Reply"
            },
            3: {
                0: "Net Unreachable",
                1: "Host Unreachable",
                2: "Protocol Unreachable",
                3: "Port Unreachable",
                4: "Fragmentation Needed and Don't Fragment was Set",
                5: "Source Route Failed",
                6: "Destination Network Unknown",
                7: "Destination Host Unknown",
                8: "Source Host Isolated",
                9: "Communication with Destination Network is Administratively Prohibited",
                10: "Communication with Destination Host is Administratively Prohibited",
                11: "Destination Network Unreachable for Type of Service",
                12: "Destination Host Unreachable for Type of Service",
                13: "Communication Administratively Prohibited",
                14: "Host Precedence Violation",
                15: "Precedence cutoff in effect"
            },
            11: {
                0: "Time to Live Exceeded in Transit",
                1: "Fragment Reassembly Time Exceeded"
            }
        }


        # ############################################################################################################ #
        # IcmpPacket Constructors                                                                                      #
        # ############################################################################################################ #
        def __init__(self, maxtime = 10, ttl = 255):
            self.__icmpTarget = ""  # Remote Host
            self.__destinationIpAddress = ""  # Remote Host IP Address
            self.__header = b''  # Header after byte packing
            self.__data = b''  # Data after encoding
            self.__dataRaw = ""  # Raw string data before encoding
            self.__icmpType = 0  # Valid values are 0-255 (unsigned int, 8 bits)
            self.__icmpCode = 0  # Valid values are 0-255 (unsigned int, 8 bits)
            self.__packetChecksum = 0  # Valid values are 0-65535 (unsigned short, 16 bits)
            self.__packetIdentifier = 0  # Valid values are 0-65535 (unsigned short, 16 bits)
            self.__packetSequenceNumber = 0  # Valid values are 0-65535 (unsigned short, 16 bits)
            self.__ipTimeout = maxtime  # Maximum clock time to allow for ping replies
            self.__ttl = ttl  # Time to live
            self.__pingSendTime = None  # Timestamp of Echo Request
            self.__RTT = 0  # RTT for request and response
            self.__receivedValidReply = False  # Was echo request successful
            self.__invalidReplyFields = None  # Reply fields that did not pass validation
            self.__replyTypeCode = None  # Store ICMP reply to check for Echo Reply in traceRoute()
            self.__isPing = False  # Differentiate printing for pings vs traceRoute()

            # Printing options
            self.__verbose = False
            self.__DEBUG_Packet = False
            self.__DEBUG_Checksum = False


        # ############################################################################################################ #
        # IcmpPacket Class Getters                                                                                     #
        # ############################################################################################################ #
        def getIcmpTarget(self):
            return self.__icmpTarget

        def getDataRaw(self):
            return self.__dataRaw

        def getDataEncoded(self):
            return self.__data

        def getIcmpType(self):
            return self.__icmpType

        def getIcmpCode(self):
            return self.__icmpCode

        def getPacketChecksum(self):
            return self.__packetChecksum

        def getPacketIdentifier(self):
            return self.__packetIdentifier

        def getPacketSequenceNumber(self):
            return self.__packetSequenceNumber

        def getTtl(self):
            return self.__ttl

        def getPingSendTime(self):
            return self.__pingSendTime

        def getRTT(self):
            return self.__RTT

        def getReceivedValidReply(self):
            return self.__receivedValidReply

        def getInvalidReplyFields(self):
            return self.__invalidReplyFields

        def getReplyTypeCode(self):
            return self.__replyTypeCode

        def getIsPing(self):
            return self.__isPing

        def getIsVerbose(self):
            return self.__verbose

        def getDebugPacket(self):
            return self.__DEBUG_Packet

        def getDebugChecksum(self):
            return self.__DEBUG_Checksum

        # ############################################################################################################ #
        # IcmpPacket Class Setters                                                                                     #
        # ############################################################################################################ #
        def setIcmpTarget(self, icmpTarget):
            self.__icmpTarget = icmpTarget

            # Only attempt to get destination address if it is not whitespace
            if len(self.__icmpTarget.strip()) > 0:
                self.__destinationIpAddress = gethostbyname(self.__icmpTarget.strip())

        def setIcmpType(self, icmpType):
            self.__icmpType = icmpType

        def setIcmpCode(self, icmpCode):
            self.__icmpCode = icmpCode

        def setPacketChecksum(self, packetChecksum):
            self.__packetChecksum = packetChecksum

        def setPacketIdentifier(self, packetIdentifier):
            self.__packetIdentifier = packetIdentifier

        def setPacketSequenceNumber(self, sequenceNumber):
            self.__packetSequenceNumber = sequenceNumber

        def setTtl(self, ttl):
            self.__ttl = ttl

        def setPingSendTime(self, timestamp):
            self.__pingSendTime = timestamp

        def setRTT(self, RTT):
            self.__RTT = RTT

        def setInvalidReplyFields(self, fields):
            self.__invalidReplyFields = fields

        def setReplyTypeCode(self, typecodelist):
            self.__replyTypeCode = typecodelist

        def setIsPing(self):
            self.__isPing = True

        def setIsVerbose(self):
            self.__verbose = True

        def setDebugPacket(self):
            self.__DEBUG_Packet = True

        def setDebugChecksum(self):
            self.__DEBUG_Checksum = True

        # ############################################################################################################ #
        # IcmpPacket Class Private Functions                                                                           #
        # ############################################################################################################ #
        def __calculateChecksum(self):
            """Calculates packet checksum from header and payload"""
            print("calculateChecksum Started for IMCP Packet...") if self.__DEBUG_Checksum else 0
            packetAsByteData = b''.join([self.__header, self.__data])
            checksum = 0

            # This checksum function will work with pairs of values with two separate 16 bit segments. Any remaining
            # 16 bit segment will be handled on the upper end of the 32 bit segment.
            countTo = (len(packetAsByteData) // 2) * 2

            # Calculate checksum for all paired segments
            print(f'{"Count":10} {"Value":10} {"Sum":10}') if self.__DEBUG_Checksum else 0
            count = 0
            while count < countTo:
                thisVal = packetAsByteData[count + 1] * 256 + packetAsByteData[count]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture 16 bit checksum as 32 bit value
                print(f'{count:10} {hex(thisVal):10} {hex(checksum):10}') if self.__DEBUG_Checksum else 0
                count = count + 2

            # Calculate checksum for remaining segment (if there are any)
            if countTo < len(packetAsByteData):
                thisVal = packetAsByteData[len(packetAsByteData) - 1]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture as 32 bit value
                print(count, "\t", hex(thisVal), "\t", hex(checksum)) if self.__DEBUG_Checksum else 0

            # Add 1's Complement Rotation to original checksum
            checksum = (checksum >> 16) + (checksum & 0xffff)   # Rotate and add to base 16 bits
            checksum = (checksum >> 16) + checksum              # Rotate and add

            answer = ~checksum                  # Invert bits
            answer = answer & 0xffff            # Trim to 16 bit value
            answer = answer >> 8 | (answer << 8 & 0xff00)
            print("Checksum: ", hex(answer)) if self.__DEBUG_Checksum else 0

            self.setPacketChecksum(answer)

        def __packHeader(self):
            """
            Packs packet header, with buffers where needed, per RFC 792 specifications.

            Type = 8 bits / 1 byte  / Format code B
            Code = 8 bits / 1 byte  / Format code B
            ICMP Header Checksum = 16 bits / 2 bytes / Format code H
            Identifier = 16 bits / 2 bytes / Format code H
            Sequence Number = 16 bits / 2 bytes / Format code H
            """

            self.__header = struct.pack("!BBHHH",
                                   self.getIcmpType(),
                                   self.getIcmpCode(),
                                   self.getPacketChecksum(),
                                   self.getPacketIdentifier(),
                                   self.getPacketSequenceNumber()
                                   )

        def __encodeData(self):
            """
            Encodes timestamp and raw data into payload for sending.

            Sending timestamp is stored for later validation.
            """
            # Store timestamp and embed in data for later validation
            data_time = struct.pack("d", time.time())
            self.setPingSendTime(struct.unpack("d", data_time)[0])

            dataRawEncoded = self.getDataRaw().encode("utf-8")

            self.__data = data_time + dataRawEncoded


        def __packAndRecalculateChecksum(self):
            """
            Constructs packet and recomputes checksum.

            Checksum is calculated with the following sequence -
            packHeader() and encodeData() transfer data to their respective bit
               locations, otherwise, the bit sequences are empty or incorrect.
            Result will set new checksum value.
            Header is rebuilt to include new checksum value.
            """
            self.__packHeader()
            self.__encodeData()
            self.__calculateChecksum()
            self.__packHeader()

        def __validateIcmpReplyPacketWithOriginalPingData(self, icmpReplyPacket):
            """
            Validates reply contents against original packet contents.

            Packet is considered valid if and only if the following fields pass:
                Identifier
                Sequence number
                Data

            Checksum and timestamp are also compared but do not invalidate reply.

            All failing fields are recorded for verbose reporting.
            """

            valid_response = True

            invalid_fields = []

            # Validate Identifier
            if icmpReplyPacket.getIcmpIdentifier() == self.getPacketIdentifier():
                icmpReplyPacket.setIcmpIdentifier_isValid(True)
                print(f"\tIdentifiers Match!\tPacket: {self.getPacketIdentifier()}\t"
                      f"Reply: {icmpReplyPacket.getIcmpIdentifier()}") if self.__DEBUG_Packet else 0
            else:
                valid_response = False
                invalid_fields.append(f"\tIdentifier - "
                                      f"Expected: '{self.getPacketIdentifier()}' "
                                      f"Received: '{icmpReplyPacket.getIcmpIdentifier()}'")
                print(f"Identifier Mismatch!\tPacket: {self.getPacketIdentifier()}\t"
                      f"Reply: {icmpReplyPacket.getIcmpIdentifier()}") if self.__DEBUG_Packet else 0

            # Validate Sequence Number
            if icmpReplyPacket.getIcmpSequenceNumber() == self.getPacketSequenceNumber():
                icmpReplyPacket.setIcmpSequenceNumber_isValid(True)
                print(f"\tSequence Numbers Match!\tPacket: {self.getPacketSequenceNumber()}\t"
                      f"Reply: {icmpReplyPacket.getIcmpSequenceNumber()}") if self.__DEBUG_Packet else 0
            else:
                valid_response = False
                invalid_fields.append(f"\tSequence Number - "
                                      f"Expected: '{self.getPacketSequenceNumber()}' "
                                      f"Received: '{icmpReplyPacket.getIcmpSequenceNumber()}'")
                print(f"Sequence Number Mismatch!\tPacket: {self.getPacketSequenceNumber()}\t"
                      f"Reply: {icmpReplyPacket.getIcmpSequenceNumber()}") if self.__DEBUG_Packet else 0

            # Validate Data
            try:
                if icmpReplyPacket.getIcmpData() == self.getDataRaw():
                    icmpReplyPacket.setIcmpData_isValid(True)
                    print(f"\tData Values Match!\tPacket: {self.getDataRaw()}\t"
                          f"Reply: {icmpReplyPacket.getIcmpData()}") if self.__DEBUG_Packet else 0
                else:
                    valid_response = False
                    invalid_fields.append(f"\tData - "
                                          f"Expected: '{self.getDataRaw()}' "
                                          f"Received: '{icmpReplyPacket.getIcmpData()}'")
                    print(f"Data Mismatch!\tPacket: {self.getDataRaw()}\t"
                          f"Reply: {icmpReplyPacket.getIcmpData()}") if self.__DEBUG_Packet else 0
            except struct.error:
                invalid_fields.append(f"\tTimestamp - "
                                          f"Expected: '{self.getPingSendTime()}' "
                                          f"Received: invalid packet structure (empty data field)")
                print("Data error: timestamp not able to be parsed") if self.__DEBUG_Packet else 0
                valid_response = False

            # Compute reply checksum
            icmpReplyPacket.setReplyChecksum()
            # Validate Header Checksum
            if icmpReplyPacket.getIcmpHeaderChecksum() == icmpReplyPacket.getReplyChecksum():
                icmpReplyPacket.setIcmpHeaderChecksum_isValid(True)
                print(f"\tChecksums Match!\tComputed: {icmpReplyPacket.getReplyChecksum()}\t"
                      f"Delivered: {icmpReplyPacket.getIcmpHeaderChecksum()}") if self.__DEBUG_Packet else 0
            else:
                invalid_fields.append(f"\tChecksum - "
                                      f"Expected: '{icmpReplyPacket.getReplyChecksum()}' "
                                      f"Received: '{icmpReplyPacket.getIcmpHeaderChecksum()}'")
                print(f"Checksum Mismatch!\tComputed: {icmpReplyPacket.getReplyChecksum()}\t"
                      f"Delivered: {icmpReplyPacket.getIcmpHeaderChecksum()}") if self.__DEBUG_Packet else 0

            # Validate Embedded Time Stamp
            try:
                if icmpReplyPacket.getDateTimeSent() == self.getPingSendTime():
                    icmpReplyPacket.setDateTimeSent_isValid(True)
                    print(f"\tTimestamps Match!\tPacket: {self.getPingSendTime()}\t"
                          f"Reply: {icmpReplyPacket.getDateTimeSent()}") if self.__DEBUG_Packet else 0
                else:
                    invalid_fields.append(f"\tTimestamp - "
                                          f"Expected: '{self.getPingSendTime()}' "
                                          f"Received: '{icmpReplyPacket.getDateTimeSent()}'")
                    print(f"Timestamp Mismatch!\tPacket: {self.getPingSendTime()}\t"
                          f"Reply: {icmpReplyPacket.getDateTimeSent()}") if self.__DEBUG_Packet else 0
            except struct.error:
                invalid_fields.append(f"\tTimestamp - "
                                          f"Expected: '{self.getPingSendTime()}' "
                                          f"Received: invalid packet structure (empty data field)")
                print("Data error: timestamp not able to be parsed") if self.__DEBUG_Packet else 0
                valid_response = False

            icmpReplyPacket.setIsValidResponse(valid_response)
            self.setInvalidReplyFields(invalid_fields)

        # ############################################################################################################ #
        # IcmpPacket Class Public Functions                                                                            #
        # ############################################################################################################ #
        def buildPacket_echoRequest(self, packetIdentifier, packetSequenceNumber):
            """Build full Echo Request packet"""
            self.setIcmpType(8)
            self.setIcmpCode(0)
            self.setPacketIdentifier(packetIdentifier)
            self.setPacketSequenceNumber(packetSequenceNumber)
            self.__dataRaw = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            self.__packAndRecalculateChecksum()

        def sendEchoRequest(self):
            """
            Sends Echo Request.

            Creates socket, sends ER packet, checks for response,
            extracts response data and address (if any),
            processes responses of Type 0, 3, or 11 and prints results.
            """
            if len(self.__icmpTarget.strip()) <= 0 | len(self.__destinationIpAddress.strip()) <= 0:
                self.setIcmpTarget("127.0.0.1")

            if self.getIsPing():
                print("Pinging (" + self.__icmpTarget + ") " + self.__destinationIpAddress)

            mySocket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)
            mySocket.settimeout(self.__ipTimeout)
            mySocket.bind(("", 0))
            mySocket.setsockopt(IPPROTO_IP, IP_TTL, struct.pack('I', self.getTtl()))

            try:
                mySocket.sendto(b''.join([self.__header, self.__data]), (self.__destinationIpAddress, 0))
                timeLeft = self.__ipTimeout
                startedSelect = time.time()
                whatReady = select.select([mySocket], [], [], timeLeft)
                endSelect = time.time()
                howLongInSelect = (endSelect - startedSelect)

                # Timeout
                if whatReady[0] == []:
                    raise timeout

                # Extract bytes object and address of reply sender
                recvPacket, addr = mySocket.recvfrom(1024)

                timeReceived = time.time()
                timeLeft = timeLeft - howLongInSelect
                if timeLeft <= 0:
                    print("*        *        *        *        *   Request timed out (By no remaining time left).")
                    raise timeout

                else:
                    # Fetch the ICMP type and code from the received packet
                    icmpType, icmpCode = recvPacket[20:22]

                    # Store sum of icmpType and icmpCode for traceRoute() loop termination
                    self.setReplyTypeCode([icmpType, icmpCode])

                    # Time Exceeded
                    if icmpType == 11:
                        # Slice out IP Header from recvPacket to account for Type 11 datagram structure
                        icmpReplyPacket = IcmpHelperLibrary.IcmpPacket_EchoReply(recvPacket[28:])

                        # Pass printing options to reply packet
                        if self.getIsVerbose():
                            icmpReplyPacket.setIsVerbose()
                        if self.getDebugPacket():
                            icmpReplyPacket.setDebugPacket()
                        if self.getDebugChecksum():
                            icmpReplyPacket.setDebugChecksum()

                        # Validate reply fields and print results
                        self.__validateIcmpReplyPacketWithOriginalPingData(icmpReplyPacket)
                        self.__receivedValidReply = icmpReplyPacket.isValidResponse()
                        if self.__receivedValidReply:
                            self.setRTT((timeReceived - icmpReplyPacket.getDateTimeSent()) * 1000)
                            icmpReplyPacket.printResultToConsole(self.getTtl(),
                                                                 timeReceived, addr, icmpType, icmpCode,
                                                                 self.getInvalidReplyFields(),
                                                                 errorCode = self.ICMPCodes[icmpType][icmpCode])
                        elif self.__DEBUG_Packet or self.__verbose:
                            icmpReplyPacket.printResultToConsole(self.getTtl(),
                                                                 timeReceived, addr, icmpType, icmpCode,
                                                                 self.getInvalidReplyFields(),
                                                                 errorCode=self.ICMPCodes[icmpType][icmpCode])
                        else:
                            print("*")

                    # Destination Unreachable
                    elif icmpType == 3:
                        print(f"Error from {addr[0]}: {self.ICMPCodes[icmpType][icmpCode]}({icmpType},{icmpCode})")
                        self.__receivedValidReply = False

                    # Echo Reply
                    elif icmpType == 0:
                        icmpReplyPacket = IcmpHelperLibrary.IcmpPacket_EchoReply(recvPacket)

                        # Pass printing options to reply packet
                        if self.getIsVerbose():
                            icmpReplyPacket.setIsVerbose()
                        if self.getDebugPacket():
                            icmpReplyPacket.setDebugPacket()
                        if self.getDebugChecksum():
                            icmpReplyPacket.setDebugChecksum()

                        self.__validateIcmpReplyPacketWithOriginalPingData(icmpReplyPacket)
                        self.__receivedValidReply = icmpReplyPacket.isValidResponse()
                        self.setRTT((timeReceived - icmpReplyPacket.getDateTimeSent())*1000)
                        icmpReplyPacket.printResultToConsole(self.getTtl(),
                                                             timeReceived, addr, icmpType, icmpCode,
                                                             self.getInvalidReplyFields())

                    else:
                        print("Error: Response out of scope")
            except timeout:
                if self.__verbose:
                    print("*        *        *        *            Request timed out.")
                else:
                    print("*")
                self.setReplyTypeCode([-99])
            finally:
                mySocket.close()

        def printIcmpPacketHeader_hex(self):
            """Prints Packet Header bytes as hexadecimal values"""
            print("Header Size: ", len(self.__header))
            for i in range(len(self.__header)):
                print("i=", i, " --> ", self.__header[i:i+1].hex())

        def printIcmpPacketData_hex(self):
            """Prints Packet Payload bytes as hexadecimal values"""
            print("Data Size: ", len(self.__data))
            for i in range(len(self.__data)):
                print("i=", i, " --> ", self.__data[i:i + 1].hex())

        def printIcmpPacket_hex(self):
            """Prints Packet bytes as hexadecimal values"""
            print("Printing packet in hex...")
            self.printIcmpPacketHeader_hex()
            self.printIcmpPacketData_hex()


    class IcmpPacket_EchoReply:
        """
        Class to hold responses to ICMP Type 8 Code 0 (Echo Request) queries.

        IcmpPacket_EchoReply objects are built within IcmpPacket objects.
        This class is primarily responsible for unpacking reply data and reporting results.
        """
        # ############################################################################################################ #
        # IcmpPacket_EchoReply Class Scope Variables                                                                   #
        # ############################################################################################################ #
        # Initialize reply packet data member as bytes object
        __recvPacket = b''

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Constructors                                                                            #
        # ############################################################################################################ #
        def __init__(self, recvPacket):
            # Reply datagram
            self.__recvPacket = recvPacket

            # Checksum computed on received data
            self.__computedChecksum = 0

            # Validation tracking
            self.__isValidResponse = False
            self.__IcmpIdentifier_isValid = False
            self.__IcmpSequenceNumber_isValid = False
            self.__IcmpData_isValid = False
            self.__IcmpHeaderChecksum_isValid = False
            self.__DateTimeSent_isValid = False

            # Printing options
            self.__verbose = False
            self.__DEBUG_Packet = False
            self.__DEBUG_Checksum = False


        # ############################################################################################################ #
        # IcmpPacket_EchoReply Getters                                                                                 #
        # ############################################################################################################ #
        def getIcmpType(self):
            return self.__unpackByFormatAndPosition("B", 20)

        def getIcmpCode(self):
            return self.__unpackByFormatAndPosition("B", 21)

        def getIcmpHeaderChecksum(self):
            return self.__unpackByFormatAndPosition("H", 22)

        def getIcmpIdentifier(self):
            return self.__unpackByFormatAndPosition("H", 24)

        def getIcmpSequenceNumber(self):
            return self.__unpackByFormatAndPosition("H", 26)

        def getDateTimeSent(self):
            return struct.unpack("d", self.__recvPacket[28:28+struct.calcsize("d")])[0]

        def getIcmpData(self):
            return self.__recvPacket[36:88].decode('utf-8')

        def getReplyChecksum(self):
            return self.__computedChecksum

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Setters                                                                                 #
        # ############################################################################################################ #
        def setIsValidResponse(self, booleanValue):
            self.__isValidResponse = booleanValue

        def setIcmpIdentifier_isValid(self, booleanValue):
            self.__IcmpIdentifier_isValid = booleanValue

        def setIcmpSequenceNumber_isValid(self, booleanValue):
            self.__IcmpSequenceNumber_isValid = booleanValue

        def setIcmpData_isValid(self, booleanValue):
            self.__IcmpData_isValid = booleanValue

        def setIcmpType_isValid(self, booleanValue):
            self.__IcmpType_isValid = booleanValue

        def setIcmpCode_isValid(self, booleanValue):
            self.__IcmpCode_isValid = booleanValue

        def setIcmpHeaderChecksum_isValid(self, booleanValue):
            self.__IcmpHeaderChecksum_isValid = booleanValue
        
        def setDateTimeSent_isValid(self, booleanValue):
            self.__DateTimeSent_isValid = booleanValue

        def setReplyChecksum(self):
            self.__calculateReplyChecksum()

        def setIsVerbose(self):
            self.__verbose = True

        def setDebugPacket(self):
            self.__DEBUG_Packet = True

        def setDebugChecksum(self):
            self.__DEBUG_Checksum = True

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Private Functions                                                                       #
        # ############################################################################################################ #
        def __unpackByFormatAndPosition(self, formatCode, basePosition):
            """Extract and decode bytes objects"""
            numberOfbytes = struct.calcsize(formatCode)
            return struct.unpack("!" + formatCode, self.__recvPacket[basePosition:basePosition + numberOfbytes])[0]

        def __calculateReplyChecksum(self):
            """Calculates packet checksum from header and payload"""
            print("calculateChecksum Started for Reply...") if self.__DEBUG_Checksum else 0
            packetAsByteData = b''.join([self.__recvPacket[20:22],
                                         self.__recvPacket[24:88]])
            checksum = 0

            # This checksum function will work with pairs of values with two separate 16 bit segments. Any remaining
            # 16 bit segment will be handled on the upper end of the 32 bit segment.
            countTo = (len(packetAsByteData) // 2) * 2

            # Calculate checksum for all paired segments
            print(f'{"Count":10} {"Value":10} {"Sum":10}') if self.__DEBUG_Checksum else 0
            count = 0
            while count < countTo:
                thisVal = packetAsByteData[count + 1] * 256 + packetAsByteData[count]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture 16 bit checksum as 32 bit value
                print(f'{count:10} {hex(thisVal):10} {hex(checksum):10}') if self.__DEBUG_Checksum else 0
                count = count + 2

            # Calculate checksum for remaining segment (if there are any)
            if countTo < len(packetAsByteData):
                thisVal = packetAsByteData[len(packetAsByteData) - 1]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture as 32 bit value
                print(count, "\t", hex(thisVal), "\t", hex(checksum)) if self.__DEBUG_Checksum else 0

            # Add 1's Complement Rotation to original checksum
            checksum = (checksum >> 16) + (checksum & 0xffff)   # Rotate and add to base 16 bits
            checksum = (checksum >> 16) + checksum              # Rotate and add

            answer = ~checksum                  # Invert bits
            answer = answer & 0xffff            # Trim to 16 bit value
            answer = answer >> 8 | (answer << 8 & 0xff00)
            print("Checksum: ", hex(answer)) if self.__DEBUG_Checksum else 0

            self.__computedChecksum = answer

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Public Functions                                                                        #
        # ############################################################################################################ #
        def printResultToConsole(self, ttl, timeReceived, addr, icmpType, icmpCode,
                                 invalid_fields = None, errorCode = None):
            """Display results of individual pings"""
            bytes = struct.calcsize("d")

            if self.__isValidResponse:
                timeSent = struct.unpack("d", self.__recvPacket[28:28 + bytes])[0]

            if self.__isValidResponse and icmpType == 0:
                print("Target reached successfully\t") if self.__verbose else 0
                print(f"TTL={ttl}\t"
                      f"RTT={((timeReceived - timeSent) * 1000):.0f} ms\t"
                      f"Type={icmpType}\t"
                      f"Code={icmpCode}\t"
                      f"Identifier: {self.getIcmpIdentifier()}\t"
                      f"Sequence Number: {self.getIcmpSequenceNumber()}\t"
                      f"Replying Address: {addr[0]}"
                     )
                print("") if (self.__verbose or self.__DEBUG_Packet) else 0
            elif self.__isValidResponse:
                print("Reply from address: ", end="") if self.__verbose else 0
                print(f"{addr[0]}\t", end="")
                print("") if self.__verbose else 0
                print(f"TTL={ttl}\t"
                      f"RTT={((timeReceived - timeSent) * 1000):.0f} ms\t"
                      f"{errorCode} ({icmpType},{icmpCode})"
                      )
                print("") if (self.__verbose or self.__DEBUG_Packet) else 0
            else:
                print(f"Invalid response from {addr[0]}.\nInvalid fields:")
                for field in invalid_fields:
                    print(field)
                print("") if (self.__verbose or self.__DEBUG_Packet) else 0


        def isValidResponse(self):
            return self.__isValidResponse

# #################################################################################################################### #
# main()                                                                                                               #
# #################################################################################################################### #
def main():
    parser = argparse.ArgumentParser(description="Ping Remote Servers")

    parser.add_argument("--host", default="8.8.8.8", help="Remote host to ping")
    parser.add_argument("--ping", action="store_true", help="Perform only server pinging without route tracing")
    parser.add_argument("--trace", action="store_true", help="Perform only route tracing without server pinging")
    parser.add_argument("-n", "--numPings", default=4, help="Number of pings to send in SendPing()")
    parser.add_argument("-m", "--maxHops", default=30, help="Maximum hops allowed in TraceRoute()")
    parser.add_argument("-t", "--maxTime", default=10, help="IP Timeout")
    parser.add_argument("-v", "--verbose", default=False, action="store_true", help="Turn on verbose printing")
    parser.add_argument("-d", "--debug", default=None, help="Turn on debug output. Accepted values: 'packet', 'checksum', 'all'")

    args = parser.parse_args()

    icmpHelperPing = IcmpHelperLibrary()

    targetHost = args.host
    ping = True
    trace = True

    if args.ping and not args.trace:
        trace = False
    if args.trace and not args.ping:
        ping = False

    n = int(args.numPings)
    maxhops = int(args.maxHops)
    maxtime = int(args.maxTime)
    verbose = args.verbose
    debug = args.debug

    if ping:
        icmpHelperPing.sendPing(targetHost, n, maxtime, verbose, debug)
    if trace:
        icmpHelperPing.traceRoute(targetHost, maxhops, maxtime, verbose, debug)


if __name__ == "__main__":
    main()
